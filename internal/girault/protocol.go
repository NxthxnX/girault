package girault

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"math/big"
)

const identityLabel = "GIRAULT-ID-v1"

// IdentityToInt строит числовой идентификатор I = SHA-256(label || name) mod n.
func IdentityToInt(name string, n *big.Int) *big.Int {
	h := sha256.New()
	h.Write([]byte(identityLabel))
	h.Write([]byte(name))
	I := new(big.Int).SetBytes(h.Sum(nil))
	return I.Mod(I, n)
}

// NewSecret генерирует закрытый ключ `s` в диапазоне [2, n).
//
// Обоснование диапазона:
//
// Согласно Теореме 8 из работы D. Pointcheval, "The Composite Discrete Logarithm
// and Secure Authentication" (PKC 2000, LNCS, vol. 1751, p. 120), протокол устойчив к
// активным атакам (со сведением стойкости к задаче факторизации N), если верхняя
// граница выбора секрета S удовлетворяет условию: S ≥ 2 * Ord(g).
//
// Поскольку доказывающий (prover) не знает факторизации n, он не может вычислить
// точное значение функции Кармайкла λ(n) или порядок элемента Ord(g).
// Однако, из теории групп и чисел следует строгое неравенство:
//
//	Ord(g) ≤ λ(n) < n
//
// Таким образом, выбор диапазона [2, n) практически гарантирует выполнение условия
// S ≥ 2 * Ord(g).
//
// Дополнительная проверка BitLen в цикле обеспечивает выбор достаточно большого числа,
// предотвращая использование тривиально малых секретов.
func NewSecret(random io.Reader, n *big.Int) (*big.Int, error) {
	limit := new(big.Int).Sub(n, two)
	for {
		s, err := rand.Int(random, limit)
		if err != nil {
			return nil, err
		}
		s.Add(s, two)
		if s.BitLen() >= n.BitLen()-8 {
			return s, nil
		}
	}
}

// ComputeV вычисляет v = g^(-s) mod n, которое участник отправляет Тренту.
func ComputeV(pp *PublicParams, s *big.Int) (*big.Int, error) {
	gs := new(big.Int).Exp(pp.G, s, pp.N)
	v := new(big.Int).ModInverse(gs, pp.N)
	if v == nil {
		return nil, errors.New("g^s не обратим по модулю n")
	}
	return v, nil
}

// IssuePublicKey выполняется Трентом: P = (v - I)^d mod n.
func IssuePublicKey(pp *PublicParams, d, v, I *big.Int) (*big.Int, error) {
	if v.Sign() <= 0 || v.Cmp(pp.N) >= 0 {
		return nil, errors.New("v вне диапазона [1, n)")
	}
	if I.Sign() < 0 || I.Cmp(pp.N) >= 0 {
		return nil, errors.New("I вне диапазона [0, n)")
	}
	base := new(big.Int).Sub(v, I)
	base.Mod(base, pp.N)
	if base.Sign() == 0 {
		return nil, errors.New("v - I ≡ 0 (mod n)")
	}
	return new(big.Int).Exp(base, d, pp.N), nil
}

// RecoverV восстанавливает P^e + I mod n. Для честно выданного ключа это g^(-s).
func RecoverV(pp *PublicParams, P, I *big.Int) *big.Int {
	x := new(big.Int).Exp(P, pp.E, pp.N)
	x.Add(x, I)
	return x.Mod(x, pp.N)
}

// VerifyPublicKey проверяет соотношение P^e + I ≡ v (mod n).
func VerifyPublicKey(pp *PublicParams, P, I, v *big.Int) bool {
	return RecoverV(pp, P, I).Cmp(new(big.Int).Mod(v, pp.N)) == 0
}
