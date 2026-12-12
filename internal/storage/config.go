package storage

import (
	"errors"
	"fmt"
)

// TrentConfig — содержимое data/trent/config.json.
type TrentConfig struct {
	Name           string `json:"name"`            // имя в журнале, например "trent"
	Listen         string `json:"listen"`          // адрес TCP, например "0.0.0.0:7000"
	ModulusBits    int    `json:"modulus_bits"`    // длина n в битах
	PublicExponent int64  `json:"public_exponent"` // e
}

// Validate проверяет обязательные поля.
func (c *TrentConfig) Validate() error {
	switch {
	case c.Name == "":
		return errors.New("config: не задано name")
	case c.Listen == "":
		return errors.New("config: не задано listen")
	case c.ModulusBits < 64:
		return fmt.Errorf("config: modulus_bits=%d слишком мало", c.ModulusBits)
	case c.PublicExponent < 3 || c.PublicExponent%2 == 0:
		return fmt.Errorf("config: public_exponent=%d должно быть нечётным и не меньше 3", c.PublicExponent)
	}
	return nil
}

// PeerConfig — содержимое data/<участник>/config.json.
type PeerConfig struct {
	Name        string `json:"name"`         // идентификатор участника, из него строится I
	DisplayName string `json:"display_name"` // имя для окна GUI
	Listen      string `json:"listen"`       // свой TCP-адрес для входящих соединений
	PeerName    string `json:"peer_name"`    // ожидаемый идентификатор собеседника
	PeerAddr    string `json:"peer_addr"`    // адрес собеседника
	TrentAddr   string `json:"trent_addr"`   // адрес Трента
}

// Validate проверяет обязательные поля.
func (c *PeerConfig) Validate() error {
	switch {
	case c.Name == "":
		return errors.New("config: не задано name")
	case c.Listen == "":
		return errors.New("config: не задано listen")
	case c.PeerName == "":
		return errors.New("config: не задано peer_name")
	case c.PeerAddr == "":
		return errors.New("config: не задано peer_addr")
	case c.TrentAddr == "":
		return errors.New("config: не задано trent_addr")
	}
	if c.DisplayName == "" {
		c.DisplayName = c.Name
	}
	return nil
}
