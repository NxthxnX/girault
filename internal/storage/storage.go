// Package storage хранит ключи и параметры в отдельных файлах:
// одно значение — один файл, большие числа — в шестнадцатеричном виде.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/NxthxnX/girault/internal/bigx"
)

const (
	permPublic = 0o644
	permSecret = 0o600
)

// Exists сообщает, существует ли файл.
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// WriteText атомарно записывает строку в файл (через временный файл и переименование).
func WriteText(path, text string, secret bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	perm := fs.FileMode(permPublic)
	if secret {
		perm = permSecret
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadText читает файл и обрезает пробельные символы по краям.
func ReadText(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// WriteBig записывает большое число в hex.
func WriteBig(path string, x *big.Int, secret bool) error {
	return WriteText(path, bigx.Hex(x)+"\n", secret)
}

// ReadBig читает большое число из hex-файла.
func ReadBig(path string) (*big.Int, error) {
	s, err := ReadText(path)
	if err != nil {
		return nil, err
	}
	x, err := bigx.ParseHex(s)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return x, nil
}

// WriteJSON записывает значение в JSON с отступами.
func WriteJSON(path string, v any, secret bool) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteText(path, string(b)+"\n", secret)
}

// ReadJSON читает JSON-файл в v.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// IsNotExist сообщает, что ошибка означает отсутствие файла.
func IsNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}

// ResolveConfig ищет файл конфигурации: как задан, затем относительно
// каталога исполняемого файла и его родителя (для запуска двойным щелчком из bin/).
func ResolveConfig(path string) (string, error) {
	candidates := []string{path}
	if !filepath.IsAbs(path) {
		if exe, err := os.Executable(); err == nil {
			dir := filepath.Dir(exe)
			candidates = append(candidates, filepath.Join(dir, path), filepath.Join(dir, "..", path))
		}
	}
	for _, c := range candidates {
		if Exists(c) {
			abs, err := filepath.Abs(c)
			if err != nil {
				return c, nil
			}
			return abs, nil
		}
	}
	return "", fmt.Errorf("файл конфигурации %q не найден (искал: %s)", path, strings.Join(candidates, "; "))
}
