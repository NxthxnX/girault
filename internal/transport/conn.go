package transport

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/NxthxnX/girault/internal/journal"
)

const (
	maxMessageSize = 1 << 20
	// IOTimeout ограничивает ожидание одного сообщения.
	IOTimeout   = 30 * time.Second
	dialTimeout = 10 * time.Second
)

// Message — полученное сообщение с исходным JSON.
type Message struct {
	Type    string          `json:"type"`
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	TS      string          `json:"ts"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Decode разбирает полезную нагрузку сообщения в v.
func (m *Message) Decode(v any) error {
	if len(m.Payload) == 0 {
		return fmt.Errorf("сообщение %s без полезной нагрузки", m.Type)
	}
	if err := json.Unmarshal(m.Payload, v); err != nil {
		return fmt.Errorf("некорректная нагрузка %s: %w", m.Type, err)
	}
	return nil
}

// RemoteError — ошибка, присланная другой стороной в сообщении ERROR.
type RemoteError struct{ Reason string }

func (e *RemoteError) Error() string {
	return "удалённая сторона сообщила об ошибке: " + e.Reason
}

// Conn — соединение с журналированием всех сообщений.
type Conn struct {
	nc     net.Conn
	r      *bufio.Reader
	log    *journal.Logger
	self   string
	remote string // имя собеседника (становится известным после первого сообщения)
}

// Dial устанавливает соединение с addr.
func Dial(addr, self, remote string, log *journal.Logger) (*Conn, error) {
	nc, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("не удалось подключиться к %s (%s): %w", remote, addr, err)
	}
	log.Infof("TCP-соединение с %s (%s) установлено", remote, addr)
	return Wrap(nc, self, remote, log), nil
}

// Wrap оборачивает принятое соединение.
func Wrap(nc net.Conn, self, remote string, log *journal.Logger) *Conn {
	r := bufio.NewReaderSize(nc, 64<<10)
	return &Conn{nc: nc, r: r, log: log, self: self, remote: remote}
}

// RemoteAddr возвращает сетевой адрес другой стороны.
func (c *Conn) RemoteAddr() string { return c.nc.RemoteAddr().String() }

// Remote возвращает имя другой стороны.
func (c *Conn) Remote() string { return c.remote }

// Close закрывает соединение.
func (c *Conn) Close() error { return c.nc.Close() }

// Send отправляет сообщение и журналирует его.
func (c *Conn) Send(typ string, payload any) error {
	env := Envelope{Type: typ, From: c.self, To: c.remote, TS: time.Now().Format(journal.TimeFormat), Payload: payload}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	c.nc.SetWriteDeadline(time.Now().Add(IOTimeout))
	if _, err := c.nc.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("отправка %s: %w", typ, err)
	}
	c.log.Sent(c.remote, string(b))
	return nil
}

// SendError отправляет сообщение об ошибке.
func (c *Conn) SendError(reason string) error {
	return c.Send(TypeError, ErrorPayload{Reason: reason})
}

// Recv получает одно сообщение и журналирует его.
func (c *Conn) Recv() (*Message, error) {
	c.nc.SetReadDeadline(time.Now().Add(IOTimeout))
	line, err := c.readLine()
	if err != nil {
		return nil, err
	}
	var m Message
	if err := json.Unmarshal(line, &m); err != nil {
		c.log.Received(c.remote, string(line))
		return nil, fmt.Errorf("некорректное сообщение: %w", err)
	}
	if m.From != "" {
		c.remote = m.From
	}
	c.log.Received(c.remote, string(line))
	return &m, nil
}

// Expect получает сообщение заданного типа. Сообщение ERROR превращается в RemoteError.
func (c *Conn) Expect(typ string, v any) (*Message, error) {
	m, err := c.Recv()
	if err != nil {
		return nil, err
	}
	if m.Type == TypeError {
		var e ErrorPayload
		m.Decode(&e)
		return m, &RemoteError{Reason: e.Reason}
	}
	if m.Type != typ {
		return m, fmt.Errorf("ожидалось сообщение %s, получено %s", typ, m.Type)
	}
	if v != nil {
		if err := m.Decode(v); err != nil {
			return m, err
		}
	}
	return m, nil
}

func (c *Conn) readLine() ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := c.r.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxMessageSize {
			return nil, errors.New("сообщение превышает допустимый размер")
		}
		if !isPrefix {
			return buf, nil
		}
	}
}
