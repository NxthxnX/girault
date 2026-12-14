// Package transport передаёт JSON-сообщения по TCP (одно сообщение на строку)
// и журналирует каждое отправленное и полученное сообщение.
package transport

// Типы сообщений.
const (
	TypeParamsRequest    = "PARAMS_REQUEST"
	TypeParamsResponse   = "PARAMS_RESPONSE"
	TypeRegisterRequest  = "REGISTER_REQUEST"
	TypeRegisterResponse = "REGISTER_RESPONSE"
	TypeKeyInit          = "KEY_INIT"
	TypeKeyReply         = "KEY_REPLY"
	TypeKeyConfirm       = "KEY_CONFIRM"
	TypeError            = "ERROR"
)

// Envelope — конверт любого сообщения.
type Envelope struct {
	Type    string `json:"type"`
	From    string `json:"from"`
	To      string `json:"to,omitempty"`
	TS      string `json:"ts"`
	Payload any    `json:"payload,omitempty"`
}

// ParamsResponse — открытые параметры схемы (hex).
type ParamsResponse struct {
	N string `json:"n"`
	E string `json:"e"`
	G string `json:"g"`
}

// RegisterRequest — запрос участника на выдачу открытого ключа.
type RegisterRequest struct {
	ID     string `json:"id"`      // строковый идентификатор
	I      string `json:"I"`       // числовой идентификатор (hex)
	V      string `json:"v"`       // v = g^(-s) mod n (hex)
	ProofT string `json:"proof_t"` // доказательство знания s: t = g^r
	ProofZ string `json:"proof_z"` // доказательство знания s: z = r + c*s
}

// RegisterResponse — открытый ключ P = (v - I)^d mod n.
type RegisterResponse struct {
	P string `json:"P"`
}

// KeyExchange — {P, I} участника (KEY_INIT и KEY_REPLY).
type KeyExchange struct {
	ID string `json:"id"`
	I  string `json:"I"`
	P  string `json:"P"`
}

// KeyConfirm — подтверждение ключа HMAC-SHA256(K, transcript).
type KeyConfirm struct {
	MAC string `json:"mac"`
}

// ErrorPayload — описание ошибки.
type ErrorPayload struct {
	Reason string `json:"reason"`
}
