package girault

import (
	"math/big"
	"testing"
)

// Учебный числовой пример протокола Жиро:
// p=919, q=839, n=771041, (e,d)=(53,420929), g=77.
var (
	exampleP      = big.NewInt(919)
	exampleQ      = big.NewInt(839)
	exampleN      = big.NewInt(771041)
	exampleE      = big.NewInt(53)
	exampleD      = big.NewInt(420929)
	exampleG      = big.NewInt(77)
	exampleLambda = big.NewInt(384642)
)

func exampleParams() *PublicParams {
	return &PublicParams{N: exampleN, E: exampleE, G: exampleG}
}

func TestExampleParameters(t *testing.T) {
	if got := new(big.Int).Mul(exampleP, exampleQ); got.Cmp(exampleN) != 0 {
		t.Fatalf("p*q = %v, ожидалось %v", got, exampleN)
	}
	if got := Lambda(exampleP, exampleQ); got.Cmp(exampleLambda) != 0 {
		t.Fatalf("λ(n) = %v, ожидалось %v", got, exampleLambda)
	}
	ed := new(big.Int).Mul(exampleE, exampleD)
	if ed.Mod(ed, exampleLambda).Cmp(one) != 0 {
		t.Fatalf("e*d mod λ(n) != 1")
	}

	// λ = 384642 = 2 * 3^3 * 17 * 419
	factors := []*big.Int{big.NewInt(2), big.NewInt(3), big.NewInt(17), big.NewInt(419)}

	if !HasMaxOrder(exampleG, exampleN, exampleLambda, factors) {
		t.Fatalf("порядок g=%s для n=%s должен быть равен λ(n)=%s", exampleG, exampleN, exampleLambda)
	}
	if HasMaxOrder(big.NewInt(4), exampleN, exampleLambda, factors) {
		t.Fatalf("квадрат 4 = 2^2 не может иметь максимальный порядок")
	}
	if err := exampleParams().Validate(); err != nil {
		t.Fatal(err)
	}
}
