package protocol

// APIVersion is the server API this package describes; MinClientAPI is the
// oldest client API the server still serves. GET /v1/info returns both, so the
// app can refuse an incompatible server early.
const (
	APIVersion   = 1
	MinClientAPI = 1
)
