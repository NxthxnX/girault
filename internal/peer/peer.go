// Package peer — логика участника протокола Жиро (Алиса или Боб).
// Любой участник может начать выработку ключа первым: у каждого всегда
// работает TCP-listener, и каждый может подключиться к собеседнику.
package peer

import (
	"crypto/rand"
	"errors"
	"fmt"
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
