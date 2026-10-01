package girault

import (
	"math/big"
	"testing"
)

// Учебный числовой пример протокола Жиро:
// p=919, q=839, n=771041, (e,d)=(53,420929), g=77, I_A=19, I_B=39.
var (
	exampleP      = big.NewInt(919)
	exampleQ      = big.NewInt(839)
	exampleN      = big.NewInt(771041)
	exampleE      = big.NewInt(53)
	exampleD      = big.NewInt(420929)
	exampleG      = big.NewInt(77)
	exampleLambda = big.NewInt(384642)
	exampleIA     = big.NewInt(19)
	exampleIB     = big.NewInt(39)
)

func exampleParams() *PublicParams {
	return &PublicParams{N: exampleN, E: exampleE, G: exampleG}
}

func TestExampleParameters(t *testing.T) {
	if got := new(big.Int).Mul(exampleP, exampleQ); got.Cmp(exampleN) != 0 {
		t.Fatalf("p*q = %s, ожидалось %s", got, exampleN)
	}
	if got := Lambda(exampleP, exampleQ); got.Cmp(exampleLambda) != 0 {
		t.Fatalf("λ(n) = %s, ожидалось %s", got, exampleLambda)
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

func TestIdentityToInt(t *testing.T) {
	a := IdentityToInt("alice", exampleN)
	if a.Cmp(IdentityToInt("alice", exampleN)) != 0 {
		t.Fatalf("идентификатор должен быть детерминированным")
	}
	if a.Cmp(IdentityToInt("bob", exampleN)) == 0 {
		t.Fatalf("разные имена дали одинаковый I")
	}
	if a.Sign() < 0 || a.Cmp(exampleN) >= 0 {
		t.Fatalf("I вне диапазона")
	}
}

func TestExampleRegistration(t *testing.T) {
	pp := exampleParams()
	cases := []struct {
		name     string
		exponent int64
		I        *big.Int
		wantV    int64
		wantP    int64
	}{
		{"Alice", 5, exampleIA, 430247, 907},
		{"Bob", 89, exampleIB, 264373, 682111},
	}
	for _, tc := range cases {
		v := new(big.Int).Exp(exampleG, big.NewInt(tc.exponent), exampleN)
		if v.Int64() != tc.wantV {
			t.Fatalf("%s: %s^%d mod n = %s, ожидалось %d", tc.name, exampleG, tc.exponent, v, tc.wantV)
		}
		P, err := IssuePublicKey(pp, exampleD, v, tc.I)
		if err != nil {
			t.Fatal(err)
		}
		if P.Int64() != tc.wantP {
			t.Fatalf("%s: P = %s, ожидалось %d", tc.name, P, tc.wantP)
		}
		if !VerifyPublicKey(pp, P, tc.I, v) {
			t.Fatalf("%s: P^e + I != v", tc.name)
		}
	}
}
