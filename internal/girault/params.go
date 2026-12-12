package girault

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"sync"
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

// GenerateSafePrime возвращает простое p = 2p'+1 длиной bits бит и p'.
// Поиск ведётся параллельно на всех ядрах, поэтому random должен быть
// безопасен для конкурентного использования.
func GenerateSafePrime(ctx context.Context, random io.Reader, bits int) (p, pPrime *big.Int, err error) {
	if bits < 16 {
		return nil, nil, fmt.Errorf("слишком малая длина safe prime: %d бит", bits)
	}
	parent := ctx
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	type result struct{ p, pp *big.Int }
	found := make(chan result, 1)
	var wg sync.WaitGroup
	workers := runtime.NumCPU()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				// rand.Prime выставляет два старших бита, поэтому 2p'+1 имеет ровно bits бит.
				q, err := rand.Prime(random, bits-1)
				if err != nil {
					return
				}
				cand := new(big.Int).Lsh(q, 1)
				cand.Add(cand, one)
				if cand.ProbablyPrime(32) {
					select {
					case found <- result{cand, q}:
						cancel()
					default:
					}
					return
				}
			}
		}()
	}
	go func() { wg.Wait(); close(found) }()
	r, ok := <-found
	if !ok {
		if err := parent.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("не удалось сгенерировать safe prime")
	}
	return r.p, r.pp, nil
}

// GenerateTrent создаёт параметры доверенного центра: n = p*q из safe primes,
// d = e^-1 mod λ(n) и g максимального порядка λ(n) = 2p'q'.
func GenerateTrent(ctx context.Context, random io.Reader, modulusBits int, e int64, progress func(string)) (*PublicParams, *TrentSecret, error) {
	if modulusBits < 64 || modulusBits%2 != 0 {
		return nil, nil, fmt.Errorf("длина модуля должна быть чётной и не меньше 64 бит, получено %d", modulusBits)
	}
	if progress == nil {
		progress = func(string) {}
	}
	E := big.NewInt(e)
	for {
		progress(fmt.Sprintf("поиск safe prime p (%d бит)...", modulusBits/2))
		p, pp, err := GenerateSafePrime(ctx, random, modulusBits/2)
		if err != nil {
			return nil, nil, err
		}
		progress(fmt.Sprintf("поиск safe prime q (%d бит)...", modulusBits/2))
		q, qp, err := GenerateSafePrime(ctx, random, modulusBits/2)
		if err != nil {
			return nil, nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != modulusBits {
			continue
		}
		lambda := new(big.Int).Mul(pp, qp)
		lambda.Lsh(lambda, 1) // λ(n) = lcm(2p', 2q') = 2p'q'
		d := new(big.Int).ModInverse(E, lambda)
		if d == nil {
			progress("e не взаимно просто с λ(n), повторная генерация")
			continue
		}
		progress("поиск генератора g максимального порядка...")
		factors := []*big.Int{two, pp, qp}
		g := big.NewInt(2)
		for !HasMaxOrder(g, n, lambda, factors) {
			g.Add(g, one)
		}
		return &PublicParams{N: n, E: E, G: g}, &TrentSecret{P: p, Q: q, D: d}, nil
	}
}
