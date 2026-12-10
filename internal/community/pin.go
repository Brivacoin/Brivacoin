package community

import "errors"

const (
	// OfficialGenesis is the one network fingerprint accepted by Vault.
	OfficialGenesis = "3e09d20123b2b425534385cca98081a4646d00854b37a0e0183678290e8c4e17"
	PinPrefix       = "BRIVACOIN_GENESIS_V1["
)

func VerifyPin(pin, id string) error {
	if id != OfficialGenesis || pin != PinPrefix+OfficialGenesis+"]" {
		return errors.New("Genesis mismatch. Use the original Brivacoin Vault release and its signed public profile")
	}
	return nil
}
