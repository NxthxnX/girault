// Package trent реализует доверенный центр протокола Жиро.
package trent

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/NxthxnX/girault/internal/bigx"
	"github.com/NxthxnX/girault/internal/girault"
	"github.com/NxthxnX/girault/internal/journal"
	"github.com/NxthxnX/girault/internal/storage"
	"github.com/NxthxnX/girault/internal/transport"
)

// Initialize генерирует параметры Трента и сохраняет их по отдельным файлам.
func Initialize(ctx context.Context, cfg storage.TrentConfig, store storage.TrentStore, log *journal.Logger) (*girault.PublicParams, error) {
	log.Infof("генерация параметров: модуль %d бит, e = %d", cfg.ModulusBits, cfg.PublicExponent)
	start := time.Now()
	pp, sec, err := girault.GenerateTrent(ctx, rand.Reader, cfg.ModulusBits, cfg.PublicExponent, func(s string) { log.Infof("%s", s) })
	if err != nil {
		return nil, err
	}
	if err := store.Save(pp, sec); err != nil {
		return nil, err
	}
	if err := store.SaveRegistry(map[string]storage.RegistryEntry{}); err != nil {
		return nil, err
	}
	log.Keyf("параметры сгенерированы за %s: n (%d бит), e = %s, g = %s", time.Since(start).Round(time.Millisecond), pp.N.BitLen(), pp.E, pp.G)
	log.Infof("публичные параметры: %s, %s, %s; секретные: %s, %s, %s (каталог %s)",
		storage.FileN, storage.FileE, storage.FileG, storage.FileD, storage.FileP, storage.FileQ, store.Dir)
	return pp, nil
}

// Server обслуживает запросы участников.
type Server struct {
	cfg   storage.TrentConfig
	store storage.TrentStore
	log   *journal.Logger
	pp    *girault.PublicParams
	sec   *girault.TrentSecret

	mu       sync.Mutex
	registry map[string]storage.RegistryEntry
}

// NewServer загружает параметры и реестр из файлов.
func NewServer(cfg storage.TrentConfig, store storage.TrentStore, log *journal.Logger) (*Server, error) {
	pp, sec, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("параметры Трента не загружены (выполните trent init): %w", err)
	}
	reg, err := store.LoadRegistry()
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, store: store, log: log, pp: pp, sec: sec, registry: reg}, nil
}

// Params возвращает открытые параметры.
func (s *Server) Params() *girault.PublicParams { return s.pp }

// Serve принимает соединения до отмены контекста.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.log.Infof("Трент слушает %s; n = %d бит, e = %s, g = %s; зарегистрировано участников: %d",
		ln.Addr(), s.pp.N.BitLen(), s.pp.E, s.pp.G, len(s.registry))
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go s.handle(nc)
	}
}

func (s *Server) handle(nc net.Conn) {
	c := transport.Wrap(nc, s.cfg.Name, nc.RemoteAddr().String(), s.log)
	defer c.Close()
	s.log.Infof("входящее соединение от %s", c.RemoteAddr())
	for {
		m, err := c.Recv()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.log.Errorf("соединение с %s: %v", c.Remote(), err)
			}
			return
		}
		switch m.Type {
		case transport.TypeParamsRequest:
			err = c.Send(transport.TypeParamsResponse, transport.ParamsResponse{
				N: bigx.Hex(s.pp.N), E: bigx.Hex(s.pp.E), G: bigx.Hex(s.pp.G),
			})
		case transport.TypeRegisterRequest:
			var req transport.RegisterRequest
			if err = m.Decode(&req); err == nil {
				var P *big.Int
				P, err = s.register(req)
				if err == nil {
					err = c.Send(transport.TypeRegisterResponse, transport.RegisterResponse{P: bigx.Hex(P)})
				}
			}
		default:
			err = fmt.Errorf("неизвестный тип сообщения %s", m.Type)
		}
		if err != nil {
			s.log.Errorf("%s: %v", m.Type, err)
			c.SendError(err.Error())
		}
	}
}

func (s *Server) register(req transport.RegisterRequest) (*big.Int, error) {
	if req.ID == "" {
		return nil, errors.New("пустой идентификатор")
	}
	I, err := bigx.ParseHex(req.I)
	if err != nil {
		return nil, fmt.Errorf("I: %w", err)
	}
	v, err := bigx.ParseHex(req.V)
	if err != nil {
		return nil, fmt.Errorf("v: %w", err)
	}
	if want := girault.IdentityToInt(req.ID, s.pp.N); want.Cmp(I) != 0 {
		return nil, fmt.Errorf("I не соответствует идентификатору %q", req.ID)
	}
	proof := &girault.Proof{}
	if proof.T, err = bigx.ParseHex(req.ProofT); err != nil {
		return nil, fmt.Errorf("proof_t: %w", err)
	}
	if proof.Z, err = bigx.ParseHex(req.ProofZ); err != nil {
		return nil, fmt.Errorf("proof_z: %w", err)
	}
	if err := girault.VerifyProof(s.pp, v, I, proof); err != nil {
		return nil, fmt.Errorf("доказательство знания s отклонено: %w", err)
	}
	s.log.Infof("%s доказал знание закрытого ключа s (g^z * v^c = t)", req.ID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.registry[req.ID]; ok && prev.V != bigx.Hex(v) {
		return nil, fmt.Errorf("идентификатор %q уже зарегистрирован с другим ключом", req.ID)
	}
	P, err := girault.IssuePublicKey(s.pp, s.sec.D, v, I)
	if err != nil {
		return nil, err
	}
	if !girault.VerifyPublicKey(s.pp, P, I, v) {
		return nil, errors.New("внутренняя ошибка: P^e + I != v")
	}
	s.registry[req.ID] = storage.RegistryEntry{I: bigx.Hex(I), V: bigx.Hex(v), P: bigx.Hex(P), IssuedAt: time.Now()}
	if err := s.store.SaveRegistry(s.registry); err != nil {
		return nil, err
	}
	s.log.Keyf("выдан открытый ключ для %s: P = (v - I)^d mod n, проверка P^e + I = v пройдена", req.ID)
	return P, nil
}
