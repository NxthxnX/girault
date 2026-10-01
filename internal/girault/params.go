package girault

import (
	"errors"
	"math/big"
)

var (
	one = big.NewInt(1)
	two = big.NewInt(2)
)

// PublicParams — открытые параметры схемы, публикуемые Трентом.
type PublicParams struct {
	N *big.Int // RSA-модуль n = p*q
	E *big.Int // открытая экспонента Трента
	G *big.Int // элемент максимального порядка в Z_n*
}

// TrentSecret — секретная часть Трента.
type TrentSecret struct {
	P, Q *big.Int // простые множители n (safe primes)
	D    *big.Int // закрытая экспонента, e*d ≡ 1 (mod λ(n))
}

// Validate проверяет базовую корректность открытых параметров.
func (pp *PublicParams) Validate() error {
	if pp == nil || pp.N == nil || pp.E == nil || pp.G == nil {
		return errors.New("параметры n, e, g не заданы")
	}
	if pp.N.Cmp(big.NewInt(3)) <= 0 {
		return errors.New("модуль n слишком мал")
	}
	if pp.E.Cmp(one) <= 0 {
		return errors.New("экспонента e должна быть больше 1")
	}
	if pp.G.Cmp(one) <= 0 || pp.G.Cmp(pp.N) >= 0 {
		return errors.New("g вне диапазона (1, n)")
	}
	if new(big.Int).GCD(nil, nil, pp.G, pp.N).Cmp(one) != 0 {
		return errors.New("g не взаимно прост с n")
	}
	return nil
}

// Lambda вычисляет функцию Кармайкла λ(n) = lcm(p-1, q-1).
func Lambda(p, q *big.Int) *big.Int {
	p1 := new(big.Int).Sub(p, one)
	q1 := new(big.Int).Sub(q, one)
	gcd := new(big.Int).GCD(nil, nil, p1, q1)
	l := new(big.Int).Mul(p1, q1)
	return l.Div(l, gcd)
}

// HasMaxOrder проверяет, что порядок g в Z_n* равен lambda.
// primeFactors — все различные простые делители lambda.
func HasMaxOrder(g, n, lambda *big.Int, primeFactors []*big.Int) bool {
	if new(big.Int).GCD(nil, nil, g, n).Cmp(one) != 0 {
		return false
	}
	if new(big.Int).Exp(g, lambda, n).Cmp(one) != 0 {
		return false
	}
	for _, r := range primeFactors {
		exp := new(big.Int).Div(lambda, r)
		if new(big.Int).Exp(g, exp, n).Cmp(one) == 0 {
			return false
		}
	}
	return true
}
