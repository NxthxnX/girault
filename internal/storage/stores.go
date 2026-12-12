package storage

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"time"

	"github.com/NxthxnX/girault/internal/girault"
)

// Имена файлов. Каждое значение хранится в отдельном файле.
const (
	FileN          = "n.hex"
	FileE          = "e.hex"
	FileG          = "g.hex"
	FileD          = "d.hex"
	FileP          = "p.hex"
	FileQ          = "q.hex"
	FileRegistry   = "registry.json"
	FileIdentity   = "identity.txt"
	FileI          = "I.hex"
	FileSecret     = "s.hex"
	FilePublicKey  = "P.hex"
	FileSessionKey = "session_key.hex"
)

func saveParams(dir string, pp *girault.PublicParams) error {
	for name, x := range map[string]*big.Int{FileN: pp.N, FileE: pp.E, FileG: pp.G} {
		if err := WriteBig(filepath.Join(dir, name), x, false); err != nil {
			return err
		}
	}
	return nil
}

func loadParams(dir string) (*girault.PublicParams, error) {
	var vals [3]*big.Int
	for i, name := range []string{FileN, FileE, FileG} {
		x, err := ReadBig(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		vals[i] = x
	}
	pp := &girault.PublicParams{N: vals[0], E: vals[1], G: vals[2]}
	if err := pp.Validate(); err != nil {
		return nil, err
	}
	return pp, nil
}

// TrentStore — файлы доверенного центра.
type TrentStore struct{ Dir string }

// RegistryEntry — запись о выданном открытом ключе.
type RegistryEntry struct {
	I        string    `json:"I"`
	V        string    `json:"v"`
	P        string    `json:"P"`
	IssuedAt time.Time `json:"issued_at"`
}

func (s TrentStore) path(name string) string { return filepath.Join(s.Dir, name) }

// HasParams сообщает, инициализирован ли Трент.
func (s TrentStore) HasParams() bool { return Exists(s.path(FileN)) && Exists(s.path(FileD)) }

// Save сохраняет открытые (n, e, g) и секретные (p, q, d) параметры по отдельным файлам.
func (s TrentStore) Save(pp *girault.PublicParams, sec *girault.TrentSecret) error {
	if err := saveParams(s.Dir, pp); err != nil {
		return err
	}
	for name, x := range map[string]*big.Int{FileD: sec.D, FileP: sec.P, FileQ: sec.Q} {
		if err := WriteBig(s.path(name), x, true); err != nil {
			return err
		}
	}
	return nil
}

// Load читает параметры Трента и проверяет их согласованность.
func (s TrentStore) Load() (*girault.PublicParams, *girault.TrentSecret, error) {
	pp, err := loadParams(s.Dir)
	if err != nil {
		return nil, nil, err
	}
	sec := &girault.TrentSecret{}
	for name, dst := range map[string]**big.Int{FileD: &sec.D, FileP: &sec.P, FileQ: &sec.Q} {
		x, err := ReadBig(s.path(name))
		if err != nil {
			return nil, nil, err
		}
		*dst = x
	}
	if new(big.Int).Mul(sec.P, sec.Q).Cmp(pp.N) != 0 {
		return nil, nil, fmt.Errorf("p*q не совпадает с n")
	}
	return pp, sec, nil
}

// LoadRegistry читает реестр выданных ключей (пустой, если файла нет).
func (s TrentStore) LoadRegistry() (map[string]RegistryEntry, error) {
	reg := map[string]RegistryEntry{}
	err := ReadJSON(s.path(FileRegistry), &reg)
	if IsNotExist(err) {
		return reg, nil
	}
	return reg, err
}

// SaveRegistry сохраняет реестр.
func (s TrentStore) SaveRegistry(reg map[string]RegistryEntry) error {
	return WriteJSON(s.path(FileRegistry), reg, false)
}

// PeerStore — файлы участника (Алисы или Боба).
type PeerStore struct{ Dir string }

func (s PeerStore) path(name string) string { return filepath.Join(s.Dir, name) }

// Path возвращает полный путь к файлу участника.
func (s PeerStore) Path(name string) string { return s.path(name) }

// SaveParams сохраняет полученные от Трента n, e, g.
func (s PeerStore) SaveParams(pp *girault.PublicParams) error { return saveParams(s.Dir, pp) }

// LoadParams читает n, e, g.
func (s PeerStore) LoadParams() (*girault.PublicParams, error) { return loadParams(s.Dir) }

// Credentials — ключевой материал участника.
type Credentials struct {
	Identity string   // строковый идентификатор
	I        *big.Int // числовой идентификатор
	S        *big.Int // закрытый ключ
	P        *big.Int // открытый ключ, выданный Трентом
}

// SaveCredentials записывает identity, I, s и P в отдельные файлы.
func (s PeerStore) SaveCredentials(c *Credentials) error {
	if err := WriteText(s.path(FileIdentity), c.Identity+"\n", false); err != nil {
		return err
	}
	if err := WriteBig(s.path(FileI), c.I, false); err != nil {
		return err
	}
	if err := WriteBig(s.path(FileSecret), c.S, true); err != nil {
		return err
	}
	return WriteBig(s.path(FilePublicKey), c.P, false)
}

// LoadCredentials читает ключевой материал участника.
func (s PeerStore) LoadCredentials() (*Credentials, error) {
	id, err := ReadText(s.path(FileIdentity))
	if err != nil {
		return nil, err
	}
	c := &Credentials{Identity: id}
	for name, dst := range map[string]**big.Int{FileI: &c.I, FileSecret: &c.S, FilePublicKey: &c.P} {
		x, err := ReadBig(s.path(name))
		if err != nil {
			return nil, err
		}
		*dst = x
	}
	return c, nil
}

// SaveSessionKey записывает итоговый 256-битный ключ в hex.
func (s PeerStore) SaveSessionKey(key []byte) error {
	return WriteText(s.path(FileSessionKey), fmt.Sprintf("%x\n", key), true)
}

// LoadSessionKey читает итоговый ключ.
func (s PeerStore) LoadSessionKey() ([]byte, error) {
	text, err := ReadText(s.path(FileSessionKey))
	if err != nil {
		return nil, err
	}
	return ParseKeyHex(text)
}

// ParseKeyHex разбирает 256-битный ключ из 64 hex-символов.
func ParseKeyHex(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if len(text) != 2*girault.KeySize {
		return nil, fmt.Errorf("ключ должен состоять из %d hex-символов, получено %d", 2*girault.KeySize, len(text))
	}
	key, err := hex.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("некорректный hex ключа: %w", err)
	}
	return key, nil
}
