package bigx

import (
	"fmt"
	"math/big"
	"strings"
)

// Hex кодирует неотрицательное число в шестнадцатеричную строку без префикса.
func Hex(x *big.Int) string {
	if x == nil {
		return ""
	}
	return x.Text(16)
}

// ParseHex разбирает шестнадцатеричную строку (допускается префикс 0x и пробелы по краям).
func ParseHex(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return nil, fmt.Errorf("пустое шестнадцатеричное число")
	}
	x, ok := new(big.Int).SetString(s, 16)
	if !ok {
		return nil, fmt.Errorf("некорректное шестнадцатеричное число %q", s)
	}
	if x.Sign() < 0 {
		return nil, fmt.Errorf("отрицательное число недопустимо")
	}
	return x, nil
}

// PadBytes возвращает big-endian представление x ровно size байт.
func PadBytes(x *big.Int, size int) []byte {
	out := make([]byte, size)
	return x.FillBytes(out)
}

// ByteLen возвращает длину модуля n в байтах.
func ByteLen(n *big.Int) int {
	return (n.BitLen() + 7) / 8
}

// SortPair сортирует два числа
func SortPair(a, b *big.Int) (*big.Int, *big.Int) {
	if a.Cmp(b) <= 0 {
		return a, b
	}
	return b, a
}
