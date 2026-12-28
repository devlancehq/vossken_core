package vault

// iconOrder: the first kind in this list that an item has picks its icon. Keep
// in step with the app's ItemIcon enum.
var iconOrder = []string{
	FieldPasskey, FieldKey, FieldWalletWords, FieldPassword, FieldTOTP, FieldURL,
	FieldPIN, FieldEmail, FieldPhone, FieldUsername, FieldText, FieldNote, FieldDate,
}

// IconLabel is the icon of an item with no known fields.
const IconLabel = "label"

// Icon returns the item's icon from its field kinds; unknown kinds don't count.
func Icon(fields []Field) string {
	present := map[string]bool{}
	for _, f := range fields {
		if !f.IsUnknown() {
			present[f.Kind] = true
		}
	}
	for _, k := range iconOrder {
		if present[k] {
			return k
		}
	}
	return IconLabel
}
