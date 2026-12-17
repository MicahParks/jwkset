package jwkset

import (
	"testing"
)

const (
	invalid = "invalid"
)

type registered interface {
	IANARegistered() bool
	String() string
}

func TestIANARegistered(t *testing.T) {
	testCases := map[string]struct {
		value registered
		want  bool
	}{
		"AlgEmpty":       {value: Alg(""), want: false},
		"AlgHPKE":        {value: AlgHPKE7KE, want: true},
		"AlgInvalid":     {value: Alg(invalid), want: false},
		"AlgProhibited":  {value: AlgHS1, want: true},
		"AlgValid":       {value: AlgHS256, want: true},
		"CrvEmpty":       {value: Crv(""), want: false},
		"CrvInvalid":     {value: Crv(invalid), want: false},
		"CrvP256":        {value: CrvP256, want: true},
		"CrvSECP256K1":   {value: CrvSECP256K1, want: true},
		"CrvX448":        {value: CrvX448, want: true},
		"KeyOpEmpty":     {value: KeyOp(""), want: false},
		"KeyOpInvalid":   {value: KeyOp(invalid), want: false},
		"KeyOpDeriveKey": {value: KeyOpDeriveKey, want: true},
		"KeyOpSign":      {value: KeyOpSign, want: true},
		"KtyAKP":         {value: KtyAKP, want: true},
		"KtyCase":        {value: Kty("ec"), want: false},
		"KtyEC":          {value: KtyEC, want: true},
		"KtyEmpty":       {value: Kty(""), want: false},
		"KtyInvalid":     {value: Kty(invalid), want: false},
		"UseEmpty":       {value: Use(""), want: false},
		"UseEnc":         {value: UseEnc, want: true},
		"UseInvalid":     {value: Use(invalid), want: false},
		"UseSig":         {value: UseSig, want: true},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			if got := tc.value.IANARegistered(); got != tc.want {
				t.Fatalf("IANARegistered() = %t, want %t.", got, tc.want)
			}
		})
	}
}

func TestString(t *testing.T) {
	for _, value := range []registered{AlgEd25519, CrvEd25519, KeyOpVerify, KtyOKP, UseSig, Alg(invalid)} {
		var want string
		switch v := value.(type) {
		case Alg:
			want = string(v)
		case Crv:
			want = string(v)
		case KeyOp:
			want = string(v)
		case Kty:
			want = string(v)
		case Use:
			want = string(v)
		}
		if value.String() != want {
			t.Errorf("String() = %q, want %q.", value.String(), want)
		}
	}
}

func TestKeyOpUse(t *testing.T) {
	ops := []KeyOp{KeyOpSign, KeyOpVerify, KeyOpEncrypt, KeyOpDecrypt, KeyOpWrapKey, KeyOpUnwrapKey, KeyOpDeriveKey, KeyOpDeriveBits}
	if len(keyOpUse) != len(ops) {
		t.Fatalf("Every registered key operation should have a use, got %d of %d.", len(keyOpUse), len(ops))
	}
	for _, op := range ops {
		use, ok := keyOpUse[op]
		if !ok || !op.IANARegistered() || !use.IANARegistered() {
			t.Errorf("Key operation %q should be registered with a registered use.", op)
		}
	}
}
