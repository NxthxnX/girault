// Package peer — логика участника протокола Жиро (Алиса или Боб).
// Любой участник может начать выработку ключа первым: у каждого всегда
// работает TCP-listener, и каждый может подключиться к собеседнику.
package peer

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"path/filepath"
	"sync"

	"github.com/NxthxnX/girault/internal/bigx"
	"github.com/NxthxnX/girault/internal/girault"
	"github.com/NxthxnX/girault/internal/journal"
	"github.com/NxthxnX/girault/internal/storage"
	"github.com/NxthxnX/girault/internal/transport"
)

// Status — состояние участника для отображения.
type Status struct {
	Name           string `json:"name"`
	DisplayName    string `json:"displayName"`
	PeerName       string `json:"peerName"`
	Listen         string `json:"listen"`
	PeerAddr       string `json:"peerAddr"`
	TrentAddr      string `json:"trentAddr"`
	DataDir        string `json:"dataDir"`
	ParamsLoaded   bool   `json:"paramsLoaded"`
	ModulusBits    int    `json:"modulusBits"`
	Registered     bool   `json:"registered"`
	Listening      bool   `json:"listening"`
	KeyEstablished bool   `json:"keyEstablished"`
	KeyPeer        string `json:"keyPeer"`
	LastError      string `json:"lastError"`
}

// Incoming — зашифрованное сообщение, полученное от собеседника.
type Incoming struct {
	From      string `json:"from"`
	IV        string `json:"iv"`
	CT        string `json:"ct"`
	Plaintext string `json:"plaintext"`
	Error     string `json:"error,omitempty"`
}

// Participant — участник протокола.
type Participant struct {
	cfg   storage.PeerConfig
	store storage.PeerStore
	log   *journal.Logger

	mu      sync.Mutex
	params  *girault.PublicParams
	creds   *storage.Credentials
	key     []byte
	keyPeer string
	lastErr string
	ln      net.Listener
}

// Open читает конфигурацию, открывает журнал и загружает уже имеющиеся файлы.
func Open(configPath string) (*Participant, error) {
	path, err := storage.ResolveConfig(configPath)
	if err != nil {
		return nil, err
	}
	var cfg storage.PeerConfig
	if err := storage.ReadJSON(path, &cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	log, err := journal.Open(cfg.Name, filepath.Join(dir, cfg.Name+".log"))
	if err != nil {
		return nil, err
	}
	p := &Participant{cfg: cfg, store: storage.PeerStore{Dir: dir}, log: log}
	p.log.Infof("запуск участника %q, конфигурация %s", cfg.Name, path)
	p.loadFiles()
	return p, nil
}

func (p *Participant) loadFiles() {
	if pp, err := p.store.LoadParams(); err == nil {
		p.params = pp
		p.log.Infof("параметры n, e, g загружены из файлов (n = %d бит)", pp.N.BitLen())
	} else if !storage.IsNotExist(err) {
		p.log.Errorf("параметры: %v", err)
	}
	if c, err := p.store.LoadCredentials(); err == nil {
		if c.Identity != p.cfg.Name {
			p.log.Errorf("identity.txt (%q) не совпадает с name в config.json (%q), ключи игнорируются", c.Identity, p.cfg.Name)
		} else {
			p.creds = c
			p.log.Infof("ключи s, P и идентификатор I загружены из файлов")
		}
	} else if !storage.IsNotExist(err) {
		p.log.Errorf("ключи участника: %v", err)
	}
	if k, err := p.store.LoadSessionKey(); err == nil && p.creds != nil {
		p.key = k
		p.keyPeer = p.cfg.PeerName
		p.log.Keyf("общий ключ загружен из %s", storage.FileSessionKey)
	}
}

// Logger возвращает журнал участника.
func (p *Participant) Logger() *journal.Logger { return p.log }

// Config возвращает конфигурацию.
func (p *Participant) Config() storage.PeerConfig { return p.cfg }

// Status возвращает текущее состояние.
func (p *Participant) Status() Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.statusLocked()
}

func (p *Participant) statusLocked() Status {
	st := Status{
		Name: p.cfg.Name, DisplayName: p.cfg.DisplayName, PeerName: p.cfg.PeerName,
		Listen: p.cfg.Listen, PeerAddr: p.cfg.PeerAddr, TrentAddr: p.cfg.TrentAddr,
		DataDir: p.store.Dir, LastError: p.lastErr,
		ParamsLoaded: p.params != nil, Registered: p.creds != nil, Listening: p.ln != nil,
		KeyEstablished: p.key != nil, KeyPeer: p.keyPeer,
	}
	if p.params != nil {
		st.ModulusBits = p.params.N.BitLen()
	}
	if p.ln != nil {
		st.Listen = p.ln.Addr().String()
	}
	return st
}

// fail журналирует ошибку и возвращает дальше.
func (p *Participant) fail(op string, err error) error {
	err = fmt.Errorf("%s: %w", op, err)
	p.log.Errorf("%v", err)
	p.mu.Lock()
	p.lastErr = err.Error()
	p.mu.Unlock()
	return err
}

func (p *Participant) clearError() {
	p.mu.Lock()
	p.lastErr = ""
	p.mu.Unlock()
}

// FetchParams запрашивает у Трента n, e, g и сохраняет их в файлы.
func (p *Participant) FetchParams() error {
	p.clearError()
	c, err := transport.Dial(p.cfg.TrentAddr, p.cfg.Name, "trent", p.log)
	if err != nil {
		return p.fail("получение параметров", err)
	}
	defer c.Close()
	if err := c.Send(transport.TypeParamsRequest, nil); err != nil {
		return p.fail("получение параметров", err)
	}
	var resp transport.ParamsResponse
	if _, err := c.Expect(transport.TypeParamsResponse, &resp); err != nil {
		return p.fail("получение параметров", err)
	}
	pp := &girault.PublicParams{}
	for _, f := range []struct {
		dst **big.Int
		hex string
	}{{&pp.N, resp.N}, {&pp.E, resp.E}, {&pp.G, resp.G}} {
		if *f.dst, err = bigx.ParseHex(f.hex); err != nil {
			return p.fail("получение параметров", err)
		}
	}
	if err := pp.Validate(); err != nil {
		return p.fail("получение параметров", err)
	}
	if err := p.store.SaveParams(pp); err != nil {
		return p.fail("сохранение параметров", err)
	}
	p.mu.Lock()
	changed := p.params != nil && p.params.N.Cmp(pp.N) != 0
	p.params = pp
	if changed {
		p.creds, p.key = nil, nil
	}
	p.mu.Unlock()
	if changed {
		p.log.Infof("параметры Трента изменились: требуется повторная регистрация")
	}
	p.log.Infof("параметры сохранены в %s, %s, %s (n = %d бит)", storage.FileN, storage.FileE, storage.FileG, pp.N.BitLen())
	return nil
}

// Register выбирает s, вычисляет v = g^(-s), доказывает Тренту знание s и получает P.
func (p *Participant) Register() error {
	p.clearError()
	p.mu.Lock()
	pp := p.params
	p.mu.Unlock()
	if pp == nil {
		return p.fail("регистрация", errors.New("сначала получите параметры у Трента"))
	}
	I := girault.IdentityToInt(p.cfg.Name, pp.N)
	s, err := girault.NewSecret(rand.Reader, pp.N)
	if err != nil {
		return p.fail("регистрация", err)
	}
	v, err := girault.ComputeV(pp, s)
	if err != nil {
		return p.fail("регистрация", err)
	}
	proof, err := girault.Prove(rand.Reader, pp, v, I, s)
	if err != nil {
		return p.fail("регистрация", err)
	}
	p.log.Keyf("выбран закрытый ключ s (%d бит), вычислено v = g^(-s) mod n", s.BitLen())

	c, err := transport.Dial(p.cfg.TrentAddr, p.cfg.Name, "trent", p.log)
	if err != nil {
		return p.fail("регистрация", err)
	}
	defer c.Close()
	req := transport.RegisterRequest{ID: p.cfg.Name, I: bigx.Hex(I), V: bigx.Hex(v), ProofT: bigx.Hex(proof.T), ProofZ: bigx.Hex(proof.Z)}
	if err := c.Send(transport.TypeRegisterRequest, req); err != nil {
		return p.fail("регистрация", err)
	}
	var resp transport.RegisterResponse
	if _, err := c.Expect(transport.TypeRegisterResponse, &resp); err != nil {
		return p.fail("регистрация", err)
	}
	P, err := bigx.ParseHex(resp.P)
	if err != nil {
		return p.fail("регистрация", err)
	}
	if !girault.VerifyPublicKey(pp, P, I, v) {
		return p.fail("регистрация", errors.New("проверка P^e + I ≡ g^(-s) mod n не пройдена"))
	}
	p.log.Keyf("получен открытый ключ P, проверка P^e + I ≡ g^(-s) mod n пройдена")
	creds := &storage.Credentials{Identity: p.cfg.Name, I: I, S: s, P: P}
	if err := p.store.SaveCredentials(creds); err != nil {
		return p.fail("сохранение ключей", err)
	}
	p.log.Infof("ключи сохранены: %s, %s, %s (секрет), %s", storage.FileIdentity, storage.FileI, storage.FileSecret, storage.FilePublicKey)
	p.mu.Lock()
	p.creds = creds
	p.key = nil
	p.mu.Unlock()
	return nil
}

// Close закрывает журнал.
func (p *Participant) Close() {
	p.mu.Lock()
	if p.ln != nil {
		p.ln.Close()
	}
	p.mu.Unlock()
	p.log.Close()
}

// Listen запускает приём входящих соединений.
func (p *Participant) Listen(ctx context.Context) error {
	ln, err := net.Listen("tcp", p.cfg.Listen)
	if err != nil {
		return p.fail("запуск listener", err)
	}
	p.mu.Lock()
	p.ln = ln
	p.mu.Unlock()
	p.log.Infof("ожидание входящих соединений на %s", ln.Addr())
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				if ctx.Err() == nil {
					p.log.Errorf("listener: %v", err)
				}
				p.mu.Lock()
				p.ln = nil
				p.mu.Unlock()
				return
			}
			go p.handleConn(nc)
		}
	}()
	return nil
}

func (p *Participant) handleConn(nc net.Conn) {
	c := transport.Wrap(nc, p.cfg.Name, nc.RemoteAddr().String(), p.log)
	defer c.Close()
	p.log.Infof("входящее соединение от %s", c.RemoteAddr())
	m, err := c.Recv()
	if err != nil {
		if !errors.Is(err, io.EOF) {
			p.log.Errorf("входящее соединение: %v", err)
		}
		return
	}
	switch m.Type {
	case transport.TypeKeyInit:
		if err := p.respondKeyExchange(c, m); err != nil {
			p.fail("выработка ключа (ответ)", err)
			c.SendError(err.Error())
		}
	default:
		p.log.Errorf("неожиданное сообщение %s", m.Type)
		c.SendError("неожиданное сообщение " + m.Type)
	}
}

// ready возвращает параметры и ключи или ошибку, если участник не зарегистрирован.
func (p *Participant) ready() (*girault.PublicParams, *storage.Credentials, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.params == nil {
		return nil, nil, errors.New("нет параметров Трента")
	}
	if p.creds == nil {
		return nil, nil, errors.New("участник не зарегистрирован у Трента")
	}
	return p.params, p.creds, nil
}

// peerValues разбирает и проверяет {id, I, P} собеседника.
func peerValues(pp *girault.PublicParams, kx transport.KeyExchange) (I, P *big.Int, err error) {
	if kx.ID == "" {
		return nil, nil, errors.New("пустой идентификатор собеседника")
	}
	if I, err = bigx.ParseHex(kx.I); err != nil {
		return nil, nil, fmt.Errorf("I: %w", err)
	}
	if P, err = bigx.ParseHex(kx.P); err != nil {
		return nil, nil, fmt.Errorf("P: %w", err)
	}
	if want := girault.IdentityToInt(kx.ID, pp.N); want.Cmp(I) != 0 {
		return nil, nil, fmt.Errorf("I не соответствует идентификатору %q", kx.ID)
	}
	return I, P, nil
}

func (p *Participant) deriveKey(pp *girault.PublicParams, creds *storage.Credentials, peerID string, peerI, peerP *big.Int) ([]byte, error) {
	raw, err := girault.RawKey(pp, peerP, peerI, creds.S)
	if err != nil {
		return nil, err
	}
	p.log.Keyf("вычислен K_raw = (P_%s^e + I_%s)^s_%s mod n (%d бит)", peerID, peerID, p.cfg.Name, raw.BitLen())
	key := girault.DeriveKey(pp.N, raw, creds.I, peerI)
	p.log.Keyf("KDF SHA-256: итоговый ключ %d бит", len(key)*8)
	return key, nil
}

func (p *Participant) confirmTag(key []byte, sender string, pp *girault.PublicParams, creds *storage.Credentials, peerI, peerP *big.Int) []byte {
	return girault.ConfirmTag(key, sender, pp.N, creds.I, creds.P, peerI, peerP)
}

func (p *Participant) acceptKey(key []byte, peerID string) error {
	if err := p.store.SaveSessionKey(key); err != nil {
		return err
	}
	p.mu.Lock()
	p.key = key
	p.keyPeer = peerID
	p.lastErr = ""
	p.mu.Unlock()
	p.log.Keyf("общий ключ с %s подтверждён обеими сторонами и сохранён в %s", peerID, storage.FileSessionKey)
	return nil
}

// StartKeyExchange — выработка ключа по инициативе этого участника:
// 1) -> {P, I}; 2) <- {P_peer, I_peer}; 3) вычисление ключа; 4) взаимное подтверждение.
func (p *Participant) StartKeyExchange() error {
	p.clearError()
	pp, creds, err := p.ready()
	if err != nil {
		return p.fail("выработка ключа", err)
	}
	p.log.Infof("инициирую выработку общего ключа с %s (%s)", p.cfg.PeerName, p.cfg.PeerAddr)
	c, err := transport.Dial(p.cfg.PeerAddr, p.cfg.Name, p.cfg.PeerName, p.log)
	if err != nil {
		return p.fail("выработка ключа", err)
	}
	defer c.Close()

	if err := c.Send(transport.TypeKeyInit, transport.KeyExchange{ID: creds.Identity, I: bigx.Hex(creds.I), P: bigx.Hex(creds.P)}); err != nil {
		return p.fail("выработка ключа", err)
	}
	var reply transport.KeyExchange
	if _, err := c.Expect(transport.TypeKeyReply, &reply); err != nil {
		return p.fail("выработка ключа", err)
	}
	peerI, peerP, err := peerValues(pp, reply)
	if err != nil {
		c.SendError(err.Error())
		return p.fail("выработка ключа", err)
	}
	key, err := p.deriveKey(pp, creds, reply.ID, peerI, peerP)
	if err != nil {
		c.SendError(err.Error())
		return p.fail("выработка ключа", err)
	}
	myTag := p.confirmTag(key, creds.Identity, pp, creds, peerI, peerP)
	if err := c.Send(transport.TypeKeyConfirm, transport.KeyConfirm{MAC: fmt.Sprintf("%x", myTag)}); err != nil {
		return p.fail("выработка ключа", err)
	}
	var conf transport.KeyConfirm
	if _, err := c.Expect(transport.TypeKeyConfirm, &conf); err != nil {
		return p.fail("подтверждение ключа", err)
	}
	if err := p.checkTag(conf.MAC, p.confirmTag(key, reply.ID, pp, creds, peerI, peerP)); err != nil {
		return p.fail("подтверждение ключа", err)
	}
	if err := p.acceptKey(key, reply.ID); err != nil {
		return p.fail("сохранение ключа", err)
	}
	return nil
}

// respondKeyExchange — выработка ключа по инициативе собеседника.
func (p *Participant) respondKeyExchange(c *transport.Conn, m *transport.Message) error {
	pp, creds, err := p.ready()
	if err != nil {
		return err
	}
	var init transport.KeyExchange
	if err := m.Decode(&init); err != nil {
		return err
	}
	p.log.Infof("%s инициировал выработку общего ключа", init.ID)
	if init.ID != p.cfg.PeerName {
		p.log.Infof("внимание: идентификатор %q отличается от ожидаемого peer_name %q", init.ID, p.cfg.PeerName)
	}
	peerI, peerP, err := peerValues(pp, init)
	if err != nil {
		return err
	}
	key, err := p.deriveKey(pp, creds, init.ID, peerI, peerP)
	if err != nil {
		return err
	}
	if err := c.Send(transport.TypeKeyReply, transport.KeyExchange{ID: creds.Identity, I: bigx.Hex(creds.I), P: bigx.Hex(creds.P)}); err != nil {
		return err
	}
	var conf transport.KeyConfirm
	if _, err := c.Expect(transport.TypeKeyConfirm, &conf); err != nil {
		return err
	}
	if err := p.checkTag(conf.MAC, p.confirmTag(key, init.ID, pp, creds, peerI, peerP)); err != nil {
		return err
	}
	myTag := p.confirmTag(key, creds.Identity, pp, creds, peerI, peerP)
	if err := c.Send(transport.TypeKeyConfirm, transport.KeyConfirm{MAC: fmt.Sprintf("%x", myTag)}); err != nil {
		return err
	}
	return p.acceptKey(key, init.ID)
}

func (p *Participant) checkTag(gotHex string, want []byte) error {
	got, err := hex.DecodeString(gotHex)
	if err != nil {
		return fmt.Errorf("MAC: %w", err)
	}
	if !hmac.Equal(got, want) {
		return errors.New("MAC подтверждения не совпал: ключи сторон различаются")
	}
	p.log.Keyf("MAC подтверждения собеседника верен: ключи совпадают")
	return nil
}

func (p *Participant) sessionKey() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.key == nil {
		return nil, errors.New("общий ключ ещё не выработан")
	}
	return append([]byte(nil), p.key...), nil
}

// SessionKeyHex возвращает итоговый 256-битный ключ в hex.
func (p *Participant) SessionKeyHex() (string, error) {
	key, err := p.sessionKey()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", key), nil
}
