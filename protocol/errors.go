package protocol

// Code is an error code of the server API.
type Code string

const (
	CodeBadRequest       Code = "BAD_REQUEST"
	CodeUnauthorized     Code = "UNAUTHORIZED"
	CodeForbidden        Code = "FORBIDDEN"
	CodeNotFound         Code = "NOT_FOUND"
	CodeConflict         Code = "CONFLICT"
	CodeSignUpNotAllowed Code = "SIGN_UP_NOT_ALLOWED"
	CodeQuotaExceeded    Code = "QUOTA_EXCEEDED"
	CodeTooManyRequests  Code = "TOO_MANY_REQUESTS"
	CodeGone             Code = "GONE"
	CodeDeviceRevoked    Code = "DEVICE_REVOKED" // this device was signed out of sync
	CodeInternal         Code = "INTERNAL"
)

type ErrorBody struct {
	Code    Code   `json:"code"`
	Message string `json:"message"`
}

// ErrorResponse is the body of every error answer.
type ErrorResponse struct {
	Error ErrorBody `json:"error"`
}

// HTTP status as a plain number, so this package needn't import net/http.
type codeInfo struct {
	status  int
	message string
}

// Fixed messages: never input or secrets, and never which check failed (all
// invite failures read the same, and so do all login failures).
var codes = map[Code]codeInfo{
	CodeBadRequest:       {400, "The request is not valid."},
	CodeUnauthorized:     {401, "Login needed."},
	CodeForbidden:        {403, "Not allowed."},
	CodeNotFound:         {404, "Not found."},
	CodeConflict:         {409, "This was changed elsewhere."},
	CodeSignUpNotAllowed: {403, "This invite can't be used to create a vault."},
	CodeQuotaExceeded:    {413, "The vault is full."},
	CodeTooManyRequests:  {429, "Too many requests. Try again later."},
	CodeGone:             {410, "This vault no longer exists on the server."},
	CodeDeviceRevoked:    {403, "This device was signed out of sync."},
	CodeInternal:         {500, "Something went wrong on the server."},
}

// Known reports whether c is one of the codes above.
func (c Code) Known() bool { _, ok := codes[c]; return ok }

// Status is the HTTP status for c (500 for an unknown code).
func (c Code) Status() int {
	if i, ok := codes[c]; ok {
		return i.status
	}
	return 500
}

// Message is the fixed message for c.
func (c Code) Message() string {
	if i, ok := codes[c]; ok {
		return i.message
	}
	return codes[CodeInternal].message
}

// NewError returns the error answer for c (an unknown code becomes INTERNAL).
func NewError(c Code) ErrorResponse {
	if !c.Known() {
		c = CodeInternal
	}
	return ErrorResponse{Error: ErrorBody{Code: c, Message: c.Message()}}
}
