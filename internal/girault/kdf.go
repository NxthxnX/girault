package girault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math/big"

	"github.com/NxthxnX/girault/internal/bigx"
)

// KeySize — длина итогового общего ключа в байтах (256 бит).
const KeySize = 32

const (
	kdfLabel     = "GIRAULT-KDF-v1"
	confirmLabel = "GIRAULT-CONFIRM-v1"
)

// DeriveKey получает 256-битный ключ из K_raw:
// K = SHA-256(label || I_min || I_max || K_raw), где числа дополнены до длины n.
// Идентификаторы упорядочиваются, поэтому ключ не зависит от того, кто начал обмен.
func DeriveKey(n, rawKey, iA, iB *big.Int) []byte {
	size := bigx.ByteLen(n)
	lo, hi := bigx.SortPair(iA, iB)
	h := sha256.New()
	writeLP(h, []byte(kdfLabel))
	writeLP(h, bigx.PadBytes(lo, size))
	writeLP(h, bigx.PadBytes(hi, size))
	writeLP(h, bigx.PadBytes(rawKey, size))
	key := h.Sum(nil)
	if len(key) != KeySize || KeySize*8 != 256 {
		panic("girault: KDF должна выдавать ровно 256 бит")
	}
	return key
}

// writeLP пишет данные с 4-байтным префиксом длины, чтобы кодирование было однозначным.
func writeLP(h hash.Hash, b []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	h.Write(l[:])
	h.Write(b)
}

// ConfirmTag — HMAC-SHA256(K, label || sender || I_min,P_min || I_max,P_max).
// Стороны обмениваются тегами, чтобы убедиться, что выработали одинаковый ключ,
// не раскрывая сам ключ.
func ConfirmTag(key []byte, sender string, n, iA, pA, iB, pB *big.Int) []byte {
	size := bigx.ByteLen(n)
	if iA.Cmp(iB) > 0 {
		iA, pA, iB, pB = iB, pB, iA, pA
	}
	m := hmac.New(sha256.New, key)
	writeLP(m, []byte(confirmLabel))
	writeLP(m, []byte(sender))
	writeLP(m, bigx.PadBytes(iA, size))
	writeLP(m, bigx.PadBytes(pA, size))
	writeLP(m, bigx.PadBytes(iB, size))
	writeLP(m, bigx.PadBytes(pB, size))
	return m.Sum(nil)
}
