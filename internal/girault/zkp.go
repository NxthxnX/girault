package girault

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"

	"github.com/NxthxnX/girault/internal/bigx"
)

const (
	zkpLabel = "GIRAULT-ZKP-v1"
	// challengeBits — длина вызова c (выход SHA-256).
	challengeBits = 256
	// hidingBits — запас длины r над c*s для статистического сокрытия s.
	hidingBits = 128
)

// Proof — неинтерактивное доказательство знания s, такого что v = g^(-s) mod n
// (протокол Шнорра в группе неизвестного порядка с преобразованием Фиата-Шамира).
type Proof struct {
	T *big.Int // коммитмент t = g^r mod n
	Z *big.Int // ответ z = r + c*s (над целыми числами)
}

// Prove строит доказательство знания s для пары (v, I).
func Prove(random io.Reader, pp *PublicParams, v, I, s *big.Int) (*Proof, error) {
	rBits := pp.N.BitLen() + challengeBits + hidingBits
	limit := new(big.Int).Lsh(one, uint(rBits))
	r, err := rand.Int(random, limit)
	if err != nil {
		return nil, err
	}
	t := new(big.Int).Exp(pp.G, r, pp.N)
	c := challenge(pp, v, I, t)
	z := new(big.Int).Mul(c, s)
	z.Add(z, r)
	return &Proof{T: t, Z: z}, nil
}

// VerifyProof проверяет g^z * v^c ≡ t (mod n).
// Верно, так как g^(r + c*s) * g^(-s*c) = g^r.
func VerifyProof(pp *PublicParams, v, I *big.Int, proof *Proof) error {
	if proof == nil || proof.T == nil || proof.Z == nil {
		return errors.New("доказательство отсутствует")
	}
	if proof.T.Sign() <= 0 || proof.T.Cmp(pp.N) >= 0 {
		return errors.New("t собеседника вне диапазона [1, n)")
	}
	if proof.Z.Sign() <= 0 {
		return errors.New("z должно быть положительным")
	}
	if proof.Z.BitLen() > 2*pp.N.BitLen()+challengeBits+hidingBits+1 {
		return errors.New("z слишком длинное")
	}
	c := challenge(pp, v, I, proof.T)
	lhs := new(big.Int).Exp(pp.G, proof.Z, pp.N)
	lhs.Mul(lhs, new(big.Int).Exp(v, c, pp.N))
	lhs.Mod(lhs, pp.N)
	if lhs.Cmp(proof.T) != 0 {
		return errors.New("проверка g^z * v^c = t не прошла")
	}
	return nil
}

func challenge(pp *PublicParams, v, I, t *big.Int) *big.Int {
	size := bigx.ByteLen(pp.N)
	h := sha256.New()
	writeLP(h, []byte(zkpLabel))
	writeLP(h, bigx.PadBytes(pp.N, size))
	writeLP(h, bigx.PadBytes(pp.E, size))
	writeLP(h, bigx.PadBytes(pp.G, size))
	writeLP(h, bigx.PadBytes(v, size))
	writeLP(h, bigx.PadBytes(I, size))
	writeLP(h, bigx.PadBytes(t, size))
	return new(big.Int).SetBytes(h.Sum(nil))
}
