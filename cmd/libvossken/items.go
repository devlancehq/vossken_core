package main

import (
	"slices"
	"strings"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// Item view returned by vossken_get_item:
//
//	{"id","rev","name","folderId":<id>|null,"createdAt","conflictOf"?,"unsupported":false,"icon",
//	 "fields":[{"id","kind","label",
//	            "hidden":<effective>,"readOnly":<unknown kind, passkey or stored app link>,"unknown":<bool>,
//	            "summary"?:"id_ed25519",                 // structured kinds
//	            "info"?:{"algorithm","digits","period"},   // totp
//	                    | {"encoding","size":<bytes>},    // key
//	                    | {"words":<count>},              // walletWords
//	                    | {"confirmed":<bool>},           // androidApp
//	                    | {"createdAt":<RFC3339 UTC>,"hasPrf":<bool>}, // passkey
//	            "parts":{"<part>":{"hidden","revealable","copyable","value"?,"empty"?}}}]}
//
// A part has "value" only when it isn't hidden. "empty": true marks a part with no value.

type itemView struct {
	ID          string      `json:"id"`
	Rev         string      `json:"rev"` // pass back to update / delete / move
	Name        string      `json:"name"`
	FolderID    *string     `json:"folderId"`
	CreatedAt   string      `json:"createdAt"`
	ConflictOf  string      `json:"conflictOf,omitempty"`
	Unsupported bool        `json:"unsupported"`
	Icon        string      `json:"icon"` // chosen from the field kinds
	Fields      []fieldView `json:"fields"`
}

type fieldView struct {
	ID       string              `json:"id"`
	Kind     string              `json:"kind"`
	Label    string              `json:"label"`
	Hidden   bool                `json:"hidden"`
	ReadOnly bool                `json:"readOnly"`
	Unknown  bool                `json:"unknown"`
	Summary  string              `json:"summary,omitempty"`
	Info     map[string]any      `json:"info,omitempty"`
	Parts    map[string]partView `json:"parts"`
}

type partView struct {
	Hidden     bool    `json:"hidden"`
	Revealable bool    `json:"revealable"`
	Copyable   bool    `json:"copyable"`
	Value      *string `json:"value,omitempty"`
	Empty      bool    `json:"empty,omitempty"`
}

func viewOf(rec *vault.Record) itemView {
	it := rec.Item
	v := itemView{ID: rec.Meta.ID, Rev: vault.Rev(rec), Name: it.Name, FolderID: it.FolderID, CreatedAt: it.CreatedAt,
		ConflictOf: it.ConflictOf, Icon: vault.Icon(it.Fields), Fields: []fieldView{}}
	for _, f := range it.Fields {
		fv := fieldView{ID: f.ID, Kind: f.Kind, Label: f.Label, Hidden: f.IsHidden(), ReadOnly: f.IsReadOnly(),
			Unknown: f.IsUnknown(), Summary: f.Summary(), Parts: map[string]partView{}}
		if f.TOTP != nil {
			fv.Info = map[string]any{"algorithm": f.TOTP.Algorithm, "digits": f.TOTP.Digits, "period": f.TOTP.Period}
		}
		if f.Key != nil {
			fv.Info = map[string]any{"encoding": f.Key.Encoding, "size": f.Key.Size()}
		}
		if f.Kind == vault.FieldWalletWords && !f.IsUnknown() {
			fv.Info = map[string]any{"words": len(strings.Fields(f.Value))}
		}
		if f.AndroidApp != nil { // whether the app's certificate is recorded yet
			fv.Info = map[string]any{"confirmed": f.AndroidApp.Confirmed()}
		}
		if f.Passkey != nil {
			fv.Info = map[string]any{"createdAt": f.Passkey.CreatedAt, "hasPrf": f.Passkey.HasPRF}
		}
		for _, part := range f.Parts() {
			pol, _ := f.Policy(part)
			pv := partView{Hidden: pol.Hidden, Revealable: pol.Revealable, Copyable: pol.Copyable,
				Empty: f.PartEmpty(part)}
			if !pol.Hidden {
				if val, err := f.Reveal(part); err == nil {
					pv.Value = &val
				}
			}
			fv.Parts[part] = pv
		}
		v.Fields = append(v.Fields, fv)
	}
	return v
}

// Item input for vossken_add_item / vossken_update_item:
//
//	{"name","folderId":<id>|null,"fields":[{
//	   "id"?,"kind","label","hidden"?,
//	   "value"?:"…",                                        // string kinds
//	   "key"?:{"value","encoding"?:"text"|"base64","fileName"?},
//	   "totp"?:{"secret","algorithm"?,"digits"?,"period"?,"issuer"?,"account"?} | "otpauth"?:"otpauth://totp/…",
//	   "androidApp"?:{"package","sha256":[hex…],"sha512":[hex…]}, // new fields only
//	   "keep"?:true,              // update: keep the stored value
//	   "keepParts"?:["value"] }], // update: keep these parts
//	 "removeReadOnly"?:["<fieldId>"]} // update: remove these read-only fields
//
// Fields keep array order. Read-only fields (passkeys, unknown kinds, stored app
// links) are never sent in "fields"; they stay in place. The only way to remove
// one is to list its ID in "removeReadOnly". Editable fields are removed by
// leaving them out.

type itemInput struct {
	Name           string       `json:"name"`
	FolderID       *string      `json:"folderId"`
	Fields         []fieldInput `json:"fields"`
	RemoveReadOnly []string     `json:"removeReadOnly"`
}

type fieldInput struct {
	ID         string                 `json:"id"`
	Kind       string                 `json:"kind"`
	Label      string                 `json:"label"`
	Hidden     bool                   `json:"hidden"`
	Value      *string                `json:"value"`
	Key        *vault.KeyValue        `json:"key"`
	TOTP       *vault.TOTPValue       `json:"totp"`
	OTPAuth    *string                `json:"otpauth"`
	AndroidApp *vault.AndroidAppValue `json:"androidApp"`
	Keep       bool                   `json:"keep"`
	KeepParts  []string               `json:"keepParts"`
}

func parseItemInput(raw []byte) (*itemInput, error) {
	var in itemInput
	if err := strictJSON(raw, &in); err != nil {
		return nil, err
	}
	return &in, nil
}

// toItem builds the vault.Item. stored is the current item for an update, nil for a new one.
func (in *itemInput) toItem(stored *vault.Item) (vault.Item, error) {
	it := vault.Item{Name: in.Name, FolderID: in.FolderID}
	for _, fi := range in.Fields {
		f, err := fi.toField(stored)
		if err != nil {
			return vault.Item{}, err
		}
		it.Fields = append(it.Fields, f)
	}
	return it, nil
}

func (fi fieldInput) toField(stored *vault.Item) (vault.Field, error) {
	f := vault.Field{ID: fi.ID, Kind: fi.Kind, Label: fi.Label, Hidden: fi.Hidden}
	payloads := 0
	for _, set := range []bool{fi.Value != nil, fi.Key != nil, fi.TOTP != nil || fi.OTPAuth != nil, fi.AndroidApp != nil} {
		if set {
			payloads++
		}
	}
	if payloads > 1 || (fi.TOTP != nil && fi.OTPAuth != nil) || (fi.Keep && (payloads > 0 || len(fi.KeepParts) > 0)) {
		return vault.Field{}, errBadInput
	}

	var old *vault.Field
	if (fi.Keep || len(fi.KeepParts) > 0) && stored != nil && fi.ID != "" {
		for i := range stored.Fields {
			if stored.Fields[i].ID == fi.ID {
				old = &stored.Fields[i]
			}
		}
	}
	if (fi.Keep || len(fi.KeepParts) > 0) && (old == nil || old.Kind != fi.Kind || old.IsReadOnly()) {
		return vault.Field{}, vault.NewError(vault.CodeInvalidArgument, "There is no stored value to keep for this field", nil)
	}
	if fi.Keep {
		f.Value, f.Key, f.TOTP = old.Value, old.Key, old.TOTP
		return f, nil
	}

	switch fi.Kind {
	case vault.FieldKey:
		f.Key = fi.Key
	case vault.FieldTOTP:
		f.TOTP = fi.TOTP
		if fi.OTPAuth != nil {
			t, err := vault.ParseOTPAuthURI(*fi.OTPAuth)
			if err != nil {
				return vault.Field{}, err
			}
			f.TOTP = t
		}
	case vault.FieldAndroidApp:
		f.AndroidApp = fi.AndroidApp
	default:
		if fi.Value != nil {
			f.Value = *fi.Value
		}
	}
	if len(fi.KeepParts) > 0 {
		if err := keepParts(&f, old, fi.KeepParts); err != nil {
			return vault.Field{}, err
		}
	}
	return f, nil
}

// keepParts copies the listed parts of a structured field from old.
func keepParts(f *vault.Field, old *vault.Field, parts []string) error {
	valid := old.Parts()
	for _, p := range parts {
		if !slices.Contains(valid, p) {
			return errBadInput
		}
	}
	keep := func(p string) bool { return slices.Contains(parts, p) }
	switch {
	case old.Key != nil:
		n := vault.KeyValue{Encoding: old.Key.Encoding}
		if f.Key != nil {
			n = *f.Key
		}
		if keep("value") { // the encoding belongs to the value
			n.Value, n.Encoding = old.Key.Value, old.Key.Encoding
		}
		if keep("fileName") {
			n.FileName = old.Key.FileName
		}
		f.Key = &n
	case old.TOTP != nil:
		if f.TOTP == nil {
			t := *old.TOTP
			f.TOTP = &t
		}
		n := *f.TOTP
		if keep("secret") {
			n.Secret = old.TOTP.Secret
		}
		if keep("issuer") {
			n.Issuer = old.TOTP.Issuer
		}
		if keep("account") {
			n.Account = old.TOTP.Account
		}
		f.TOTP = &n
	default:
		return errBadInput // string kinds use "keep"
	}
	return nil
}
