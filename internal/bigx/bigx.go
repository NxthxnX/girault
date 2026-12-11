package bigx

import "math/big"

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
