package girault

import (
	"bytes"
	"context"
	"crypto/rand"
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
	exampleVA     = big.NewInt(430247)
	exampleVB     = big.NewInt(264373)
	examplePA     = big.NewInt(907)
	examplePB     = big.NewInt(682111)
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
		wantV    *big.Int
		wantP    *big.Int
	}{
		{"Alice", 5, exampleIA, exampleVA, examplePA},
		{"Bob", 89, exampleIB, exampleVB, examplePB},
	}
	for _, tc := range cases {
		v := new(big.Int).Exp(exampleG, big.NewInt(tc.exponent), exampleN)
		if v.Cmp(tc.wantV) != 0 {
			t.Fatalf("%s: %s^%d mod n = %s, ожидалось %s", tc.name, exampleG, tc.exponent, v, tc.wantV)
		}
		P, err := IssuePublicKey(pp, exampleD, v, tc.I)
		if err != nil {
			t.Fatal(err)
		}
		if P.Cmp(tc.wantP) != 0 {
			t.Fatalf("%s: P = %s, ожидалось %s", tc.name, P, tc.wantP)
		}
		if !VerifyPublicKey(pp, P, tc.I, v) {
			t.Fatalf("%s: P^e + I != v", tc.name)
		}
	}
}

func TestDeriveKey(t *testing.T) {
	raw := big.NewInt(123456)
	k1 := DeriveKey(exampleN, raw, exampleIA, exampleIB)
	k2 := DeriveKey(exampleN, raw, exampleIA, exampleIB)
	k3 := DeriveKey(exampleN, raw, exampleIB, exampleIA)
	k4 := DeriveKey(exampleN, big.NewInt(123457), exampleIA, exampleIB)
	if len(k1) != KeySize || KeySize*8 != 256 {
		t.Fatalf("длина ключа %d байт, ожидалось 32", len(k1))
	}
	if !bytes.Equal(k1, k2) || !bytes.Equal(k1, k3) {
		t.Fatalf("KDF должна быть детерминированной и симметричной")
	}
	if bytes.Equal(k1, k4) {
		t.Fatalf("разные K_raw дали одинаковый ключ")
	}
}

func TestConfirmTag(t *testing.T) {
	key := DeriveKey(exampleN, big.NewInt(42), exampleIA, exampleIB)
	pA, pB := big.NewInt(907), big.NewInt(682111)
	a := ConfirmTag(key, "alice", exampleN, exampleIA, pA, exampleIB, pB)
	b := ConfirmTag(key, "alice", exampleN, exampleIB, pB, exampleIA, pA)
	if !bytes.Equal(a, b) {
		t.Fatalf("тег не должен зависеть от порядка пар")
	}
	if bytes.Equal(a, ConfirmTag(key, "bob", exampleN, exampleIA, pA, exampleIB, pB)) {
		t.Fatalf("теги разных отправителей совпали")
	}
}

// Наш вариант протокола использует v = g^(-s). При s = λ - k имеем g^(-s) = g^k,
// поэтому на тех же числах получаются те же открытые ключи, что в учебном примере.
func TestExampleStaticKeyAgreement(t *testing.T) {
	pp := exampleParams()
	sA := new(big.Int).Sub(exampleLambda, big.NewInt(5))
	sB := new(big.Int).Sub(exampleLambda, big.NewInt(89))

	vA, err := ComputeV(pp, sA)
	if err != nil {
		t.Fatal(err)
	}
	vB, err := ComputeV(pp, sB)
	if err != nil {
		t.Fatal(err)
	}
	if vA.Cmp(exampleVA) != 0 || vB.Cmp(exampleVB) != 0 {
		t.Fatalf("v_A=%s v_B=%s, ожидалось %s и %s", vA, vB, exampleVA, exampleVB)
	}

	PA, err := IssuePublicKey(pp, exampleD, vA, exampleIA)
	if err != nil {
		t.Fatal(err)
	}
	PB, err := IssuePublicKey(pp, exampleD, vB, exampleIB)
	if err != nil {
		t.Fatal(err)
	}
	if PA.Cmp(examplePA) != 0 || PB.Cmp(examplePB) != 0 {
		t.Fatalf("P_A=%s P_B=%s, ожидалось %s и %s", PA, PB, examplePA, examplePB)
	}

	// Боб получает {P_A, I_A}, Алиса получает {P_B, I_B}.
	kBob, err := RawKey(pp, PA, exampleIA, sB)
	if err != nil {
		t.Fatal(err)
	}
	kAlice, err := RawKey(pp, PB, exampleIB, sA)
	if err != nil {
		t.Fatal(err)
	}
	if kAlice.Cmp(kBob) != 0 {
		t.Fatalf("K_raw не совпадают: Алиса %s, Боб %s", kAlice, kBob)
	}

	// g^(-s_A*s_B) = g^(-(λ-5)(λ-89)) = g^(-445)
	want := new(big.Int).ModInverse(new(big.Int).Exp(exampleG, big.NewInt(445), exampleN), exampleN)
	if kAlice.Cmp(want) != 0 {
		t.Fatalf("K_raw = %s, ожидалось g^(-445) = %s", kAlice, want)
	}
	t.Logf("K_raw = %s", kAlice)

	keyA := DeriveKey(exampleN, kAlice, exampleIA, exampleIB)
	keyB := DeriveKey(exampleN, kBob, exampleIB, exampleIA)
	if len(keyA) != KeySize || KeySize*8 != 256 || !bytes.Equal(keyA, keyB) {
		t.Fatalf("итоговые ключи не совпадают или не 256 бит")
	}
}

// Итоговый ключ примера k = 517619 получен в варианте с эфемерными ключами:
// k = r_B^(d_A) * (p_B^e + I_B)^(e_A), где r_B = g^(e_B).
func TestExampleEphemeral(t *testing.T) {
	var (
		exampleEA = big.NewInt(15)
		exampleEB = big.NewInt(83)
		exampleRA = big.NewInt(297843)
		exampleRB = big.NewInt(312102)
		exampleK  = big.NewInt(517619)
	)
	pp := exampleParams()
	dA, dB := big.NewInt(5), big.NewInt(89)

	rA := new(big.Int).Exp(exampleG, exampleEA, exampleN)
	rB := new(big.Int).Exp(exampleG, exampleEB, exampleN)
	if rA.Cmp(exampleRA) != 0 || rB.Cmp(exampleRB) != 0 {
		t.Fatalf("r_A=%s r_B=%s, ожидалось %s и %s", rA, rB, exampleRA, exampleRB)
	}

	kAlice := new(big.Int).Exp(rB, dA, exampleN)
	kAlice.Mul(kAlice, new(big.Int).Exp(RecoverV(pp, examplePB, exampleIB), exampleEA, exampleN))
	kAlice.Mod(kAlice, exampleN)

	kBob := new(big.Int).Exp(rA, dB, exampleN)
	kBob.Mul(kBob, new(big.Int).Exp(RecoverV(pp, examplePA, exampleIA), exampleEB, exampleN))
	kBob.Mod(kBob, exampleN)

	if kAlice.Cmp(exampleK) != 0 || kBob.Cmp(exampleK) != 0 {
		t.Fatalf("k_A=%s k_B=%s, ожидалось %s", kAlice, kBob, exampleK)
	}
}

func TestExampleZKP(t *testing.T) {
	pp := exampleParams()
	s := new(big.Int).Sub(exampleLambda, big.NewInt(5))
	v, _ := ComputeV(pp, s)
	proof, err := Prove(rand.Reader, pp, v, exampleIA, s)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(pp, v, exampleIA, proof); err != nil {
		t.Fatalf("честное доказательство отклонено: %v", err)
	}
	// Мэллори пытается выдать то же доказательство за другой идентификатор.
	if err := VerifyProof(pp, v, exampleIB, proof); err == nil {
		t.Fatalf("доказательство для чужого I принято")
	}
	// Доказательство без знания s.
	forged := &Proof{T: proof.T, Z: new(big.Int).Add(proof.Z, one)}
	if err := VerifyProof(pp, v, exampleIA, forged); err == nil {
		t.Fatalf("поддельное доказательство принято")
	}
}

// Полный цикл: генерация Трента, регистрация, выработка ключа.
func TestFullProtocolRandom(t *testing.T) {
	bits := 1024
	if testing.Short() {
		bits = 256
	}
	pp, sec, err := GenerateTrent(context.Background(), rand.Reader, bits, 65537, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pp.N.BitLen() != bits {
		t.Fatalf("длина n = %d бит, ожидалось %d", pp.N.BitLen(), bits)
	}
	if new(big.Int).Mul(sec.P, sec.Q).Cmp(pp.N) != 0 {
		t.Fatalf("n != p*q")
	}
	pPrime := new(big.Int).Rsh(sec.P, 1)
	qPrime := new(big.Int).Rsh(sec.Q, 1)
	lambda := Lambda(sec.P, sec.Q)
	if !HasMaxOrder(pp.G, pp.N, lambda, []*big.Int{two, pPrime, qPrime}) {
		t.Fatalf("g не имеет максимального порядка")
	}

	type party struct {
		name    string
		I, s, P *big.Int
	}
	register := func(name string) party {
		I := IdentityToInt(name, pp.N)
		s, err := NewSecret(rand.Reader, pp.N)
		if err != nil {
			t.Fatal(err)
		}
		v, err := ComputeV(pp, s)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := Prove(rand.Reader, pp, v, I, s)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyProof(pp, v, I, proof); err != nil {
			t.Fatalf("%s: ZKP отклонено: %v", name, err)
		}
		P, err := IssuePublicKey(pp, sec.D, v, I)
		if err != nil {
			t.Fatal(err)
		}
		if !VerifyPublicKey(pp, P, I, v) {
			t.Fatalf("%s: P^e + I != g^(-s)", name)
		}
		return party{name, I, s, P}
	}
	alice := register("alice")
	bob := register("bob")

	rawB, err := RawKey(pp, alice.P, alice.I, bob.s)
	if err != nil {
		t.Fatal(err)
	}
	rawA, err := RawKey(pp, bob.P, bob.I, alice.s)
	if err != nil {
		t.Fatal(err)
	}
	if rawA.Cmp(rawB) != 0 {
		t.Fatalf("K_raw не совпадают")
	}
	kA := DeriveKey(pp.N, rawA, alice.I, bob.I)
	kB := DeriveKey(pp.N, rawB, bob.I, alice.I)
	if !bytes.Equal(kA, kB) || len(kA)*8 != 256 {
		t.Fatalf("итоговые 256-битные ключи не совпадают")
	}

	// Злоумышленник с чужим s не получает тот же ключ.
	eve, _ := NewSecret(rand.Reader, pp.N)
	rawE, _ := RawKey(pp, alice.P, alice.I, eve)
	if rawE.Cmp(rawA) == 0 {
		t.Fatalf("ключ совпал без знания s_B")
	}
}
