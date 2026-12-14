// Package journal ведёт журнал событий и сообщений с метками времени
package journal

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Уровни записей.
const (
	LevelInfo  = "INFO"
	LevelSend  = "SEND"
	LevelRecv  = "RECV"
	LevelKey   = "KEY"
	LevelError = "ERROR"
)

// TimeFormat — формат метки времени (RFC 3339 с миллисекундами и часовым поясом).
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Entry — одна запись журнала.
type Entry struct {
	Time  string `json:"time"`
	Actor string `json:"actor"`
	Level string `json:"level"`
	Peer  string `json:"peer,omitempty"`
	Text  string `json:"text"`
}

// String форматирует запись в одну строку.
func (e Entry) String() string {
	switch e.Level {
	case LevelSend:
		return fmt.Sprintf("%s [%s] %-5s -> %s %s", e.Time, e.Actor, e.Level, e.Peer, e.Text)
	case LevelRecv:
		return fmt.Sprintf("%s [%s] %-5s <- %s %s", e.Time, e.Actor, e.Level, e.Peer, e.Text)
	default:
		return fmt.Sprintf("%s [%s] %-5s %s", e.Time, e.Actor, e.Level, e.Text)
	}
}

// Logger пишет журнал. Безопасен для конкурентного использования.
type Logger struct {
	mu      sync.Mutex
	actor   string
	file    *os.File
	stdout  io.Writer
	history []Entry
}

const historyLimit = 2000

// Open открывает (дописывает) файл журнала и дублирует записи в stdout.
func Open(actor, path string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	return &Logger{actor: actor, file: f, stdout: os.Stdout}, nil
}

// Close закрывает файл журнала.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *Logger) write(level, peer, text string) {
	e := Entry{Time: time.Now().Format(TimeFormat), Actor: l.actor, Level: level, Peer: peer, Text: text}
	line := e.String() + "\n"
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		l.file.WriteString(line)
	}
	if l.stdout != nil {
		io.WriteString(l.stdout, line)
	}
	l.history = append(l.history, e)
	if len(l.history) > historyLimit {
		l.history = l.history[len(l.history)-historyLimit:]
	}
}

// Infof пишет информационное сообщение.
func (l *Logger) Infof(format string, args ...any) {
	l.write(LevelInfo, "", fmt.Sprintf(format, args...))
}

// Keyf пишет событие, связанное с ключами.
func (l *Logger) Keyf(format string, args ...any) {
	l.write(LevelKey, "", fmt.Sprintf(format, args...))
}

// Errorf пишет ошибку.
func (l *Logger) Errorf(format string, args ...any) {
	l.write(LevelError, "", fmt.Sprintf(format, args...))
}

// Sent журналирует отправленное сообщение целиком.
func (l *Logger) Sent(peer, message string) { l.write(LevelSend, peer, message) }

// Received журналирует полученное сообщение целиком.
func (l *Logger) Received(peer, message string) { l.write(LevelRecv, peer, message) }
