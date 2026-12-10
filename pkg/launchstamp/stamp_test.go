package launchstamp

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// A public timestamp reply over an unrelated random digest, captured on
// 2026-12-03. Also independently verified with OpenSSL and Trusted Root G4.
// Base64 encoding keeps the source distribution text-only.
const fixture = `
MIIXczADAgEAMIIXagYJKoZIhvcNAQcCoIIXWzCCF1cCAQMxDzANBglghkgBZQMEAgEFADCBggYL
KoZIhvcNAQkQAQSgcwRxMG8CAQEGCWCGSAGG/WwHATAxMA0GCWCGSAFlAwQCAQUABCAbmUObZ/Fu
ZkRAGnyzFJnApIo8eMZzWqcjcOvVJ7Z4gAIRAPsBzpkUb/0Yhs+yUjeegs4YDzIwMjYxMjAzMjE0
MDAzWgIIEzRFUsx6TgqgghM6MIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTANBgkqhkiG
9w0BAQsFADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMT
OERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0Ex
MB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzELMAkGA1UEBhMCVVMxFzAVBgNVBAoT
DkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJEaWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3Rh
bXAgUmVzcG9uZGVyIDIwMjYgMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7pvLJ
/s1K+NSbTGWz/TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMx
t9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkUxDjLJhBI+qiZ
P3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZEeoy/0B8Zm+nzKBgSWG52lCO1
w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEOvZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/wh
ITPAo9b75Zr4Ta6Mj3URm26QZYMn/FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QT
Fg33otX+bFRsIolvykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrLl5ya0m5doH/S
cpaZCZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW83vV8d67W
owuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjdzi0xlp70W+ow63/0++YD
EX1M0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9icflf55W1zOEKAcJVAIXpcMCU9AgMBAAGj
ggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0GA1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNV
HSMEGDAWgBTvb1NK6eQGfHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAww
CgYIKwYBBQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5k
aWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdp
Q2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEyNTYyMDI1Q0ExLmNydDBfBgNVHR8E
WDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1l
U3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJ
YIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQI
ENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGhz45F4Wt4WGdN
dIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfHhHv1mx9EVh71SJelcEN/oORS
jXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy
0PxpawPtGRyaBVGzq+UiTfM8pD7KVyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JE
TjajHug2AL+v5jhtKVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ9lOCLLYcsQeS
WmvKqzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs0NzU/+xX
7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGRsMNbXmMREUTgu+Oca7Y7
3MPWcslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJNt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6
jATlWJdYeeDRGCyatf8R1hSjzSvdN8yWQPT9gzCCBrQwggScoAMCAQICEA3HrFcF/yGZLkBDIgw6
SYYwDQYJKoZIhvcNAQELBQAwYjELMAkGA1UEBhMCVVMxFTATBgNVBAoTDERpZ2lDZXJ0IEluYzEZ
MBcGA1UECxMQd3d3LmRpZ2ljZXJ0LmNvbTEhMB8GA1UEAxMYRGlnaUNlcnQgVHJ1c3RlZCBSb290
IEc0MB4XDTI1MDUwNzAwMDAwMFoXDTM4MDExNDIzNTk1OVowaTELMAkGA1UEBhMCVVMxFzAVBgNV
BAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFt
cGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
ggIBALR4MdMKmEFyvjxGwBysddujRmh0tFEXnU2tjQ2UtZmWgyxU7UNqEY81FzJsQqr5G7A6c+Gh
/qm8Xi4aPCOo2N8S9SLrC6Kbltqn7SWCWgzbNfiR+2fkHUiljNOqnIVD/gG3SYDEAd4dg2dDGpeZ
GKe+42DFUF0mR/vtLa4+gKPsYfwEu7EEbkC9+0F2w4QJLVSTEG8yAR2CQWIM1iI5PHg62IVwxKSp
O0XaF9DPfNBKS7Zazch8NF5vp7eaZ2CVNxpqumzTCNSOxm+SAWSuIr21Qomb+zzQWKhxKTVVgtmU
PAW35xUUFREmDrMxSNlr/NsJyUXzdtFUUt4aS4CEeIY8y9IaaGBpPNXKFifinT7zL2gdFpBP9qh8
SdLnEut/GcalNeJQ55IuwnKCgs+nrpuQNfVmUB5KlCX3ZA4x5HHKS+rqBvKWxdCyQEEGcbLe1b8A
w4wJkhU1JrPsFfxW1gaou30yZ46t4Y9F20HHfIY4/6vHespYMQmUiote8ladjS/nJ0+k6Mvqzfpz
PDOy5y6gqztiT96Fv/9bH7mQyogxG9QEPHrPV6/7umw052AkyiLA6tQbZl1KhBtTasySkuJDpsZG
Kdlsjg4u70EwgWbVRSX1Wd4+zoFpp4Ra+MlKM2baoD6x0VR4RjSpWM8o5a6D8bpfm4CLKczsG7Zr
IGNTAgMBAAGjggFdMIIBWTASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBTvb1NK6eQGfHrK
4pBW9i/USezLTjAfBgNVHSMEGDAWgBTs1+OC0nFdZEzfLmc/57qYrhwPTzAOBgNVHQ8BAf8EBAMC
AYYwEwYDVR0lBAwwCgYIKwYBBQUHAwgwdwYIKwYBBQUHAQEEazBpMCQGCCsGAQUFBzABhhhodHRw
Oi8vb2NzcC5kaWdpY2VydC5jb20wQQYIKwYBBQUHMAKGNWh0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0
LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3J0MEMGA1UdHwQ8MDowOKA2oDSGMmh0dHA6Ly9j
cmwzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRSb290RzQuY3JsMCAGA1UdIAQZMBcwCAYG
Z4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEAF877FoAc/gc9EXZxML2+C8i1
NKZ/zdCHxYgaMH9Pw5tcBnPw6O6FTGNpoV2V4wzSUGvI9NAzaoQk97frPBtIj+ZLzdp+yXdhOP4h
CFATuNT+ReOPK0mCefSG+tXqGpYZ3essBS3q8nL2UwM+NMvEuBd/2vmdYxDCvwzJv2sRUoKEfJ+n
N57mQfQXwcAEGCvRR2qKtntujB71WPYAgwPyWLKu6RnaID/B0ba2H3LUiwDRAXx1Neq9ydOal95C
HfmTnM4I+ZI2rVQfjXQA1WSjjf4J2a7jLzWGNqNX+DF0SQzHU0pTi4dBwp9nEC8EAqoxW6q17r0z
0noDjs6+BFo+z7bKSBwZXTRNivYuve3L2oiKNqetRHdqfMTCW/NmKLJ9M+MtucVGyOxiDf06VXxy
KkOirv6o02OoXN4bFzK0vlNMsvhlqgF2puE6FndlENSmE+9JGYxOGLS/D284NHNboDGcmWXfwXRy
4kbu4QFhOm0xJuF2EZAOk5eCkhSxZON3rGlHqhpB/8MluDezooIs8CVnrpHMiD2wL40mm53+/j7t
FaxYKIqL0Q4ssd8xHZnIn/7GELH3IdvG2XlM9q7WP/UwgOkw/HQtyRN62JK4S1C8uw3PdBunvAZa
psiI5YKdvlarEvf8EA+8hcpSM9LHJmyrxaFtoza2zNaQ9k+5t1wwggWNMIIEdaADAgECAhAOmxiO
+dAt5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdp
Q2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNVBAMTG0RpZ2lDZXJ0IEFz
c3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBaFw0zMTExMDkyMzU5NTlaMGIxCzAJBgNV
BAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20x
ITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIP
ADCCAgoCggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3EMB/z
G6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKyunWZanMylNEQRBAu
34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsFxl7sWxq868nPzaw0QF+xembud8hI
qGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU15zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN
2NQ3pC4FfYj1gj4QkXCrVYJBMtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn
3aQnvKFPObURWBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxBYKqxYxhElRp2
Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5SUUd0viastkF13nqsX40/ybzT
QRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+xq4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+Y
HS312amyHeUbAgMBAAGjggE6MIIBNjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFd
ZEzfLmc/57qYrhwPTzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8E
BAMCAYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5j
b20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydEFzc3Vy
ZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0aHR0cDovL2NybDMuZGlnaWNlcnQuY29t
L0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcN
AQEMBQADggEBAHCgv0NcVec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0a
FPQTSnovLbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65ZyoUi0
mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFWjuyk1T3osdz9HNj0
d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPFmCLBsln1VWvPJ6tsds5vIy30fnFq
I2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9ztwGpn1eqXijiuZQxggN8MIIDeAIBATB9MGkxCzAJ
BgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1
c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MP
j/mSGDUwDQYJYIZIAWUDBAIBBQCggdEwGgYJKoZIhvcNAQkDMQ0GCyqGSIb3DQEJEAEEMBwGCSqG
SIb3DQEJBTEPFw0yNjEyMDMyMTQwMDNaMCsGCyqGSIb3DQEJEAIMMRwwGjAYMBYEFFHZq9oDSXPY
T0JmrKSCSOazacQ5MC8GCSqGSIb3DQEJBDEiBCBpr+aq0m2bVIx10kJCm6K0kyxROcauG4GK4uNZ
FZ6+0DA3BgsqhkiG9w0BCRACLzEoMCYwJDAiBCAtoJ2n9BMfn+cttsXm6cllZ1WvBD8ep0LMDSEg
4UHr/DANBgkqhkiG9w0BAQEFAASCAgAKCTMWfRAL4uQUvz1q3YHNTWmRjAwZUlT7fhnevtAe6QQ7
kqWcm6Do6G/gmlD93yd1h+cVildcl63wIUpbnuu/2I2Br1VHuGyxfk51wBdh4S/gVH6LknbvndfV
uEbvDSyLTrbK7aSyIMq5Hlh9lxl+JzZIG7x3PMN8rvlZiurdWL+ysbBtqnR+Y68Al9EJZduvtIoq
25ks8qu2tIMeF0cCpRycrcAFp52RDFdF3C1zkD0X3/oJXQ5JPpp6iTlngUggo/W6yIEujDiXuB/6
5K85tzgajgM+iBFKsGWGSLfswhMZcUxMGDd3JW12m+u5bmI1ngIbK+4TGA9nyzW71JYmnO/rpuDc
fKsz/8r4CnA1SbJ8nnChsuRjBhTw7Ezd7KwHYgoBCjwkj2WEY3nZVcPfAr77m+nR/lWAUwnytE89
8pzSvmattxva8ZbeWbSaDctsYKULkte3Hia0fWOGfJYbiJP8P3t2NW+/v2r5ilU0Fik24jmXaDFn
cMwJH+OQibSWMAJT4GOxmf/btqOAsKBLcAXv1logIElhoQwKcB+wZO0TQ+YvpQ+uKnKg+B17X1Zs
8HydVAquW+tJIffWdjzYvQiuesbRTJ/3N+DELRrPtZqegdGkq3TqRNOWYd9i5vzeJSc0wfQq3HoG
dbarMDfVucahqsidkACiqoC+Lvk+VQ==
`

func sample(t testing.TB) ([]byte, [32]byte, *big.Int) {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(fixture)
	if err != nil {
		t.Fatal(err)
	}
	return b, [32]byte{0x1b, 0x99, 0x43, 0x9b, 0x67, 0xf1, 0x6e, 0x66, 0x44, 0x40, 0x1a, 0x7c, 0xb3, 0x14, 0x99, 0xc0, 0xa4, 0x8a, 0x3c, 0x78, 0xc6, 0x73, 0x5a, 0xa7, 0x23, 0x70, 0xeb, 0xd5, 0x27, 0xb6, 0x78, 0x80}, big.NewInt(0x13344552cc7a4e0a)
}

func TestOfflineTimestamp(t *testing.T) {
	body, imprint, nonce := sample(t)
	r, b, err := compact(body, imprint, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if len(r) != 565 || len(b) != 3497 {
		t.Fatal(len(r), len(b))
	}
	want := time.Date(2026, 12, 3, 21, 40, 3, 0, time.UTC)
	if at, err := Verify(imprint, r, b); err != nil || !at.Equal(want) {
		t.Fatal(at, err)
	}
	t.Logf("8760 timestamp receipts + one shared bundle = %d bytes", 8760*len(r)+len(b))
	for _, i := range []int{0, 1, 8, 16, 17, 36, 37, 52, 53, len(r) - 1} {
		m := bytes.Clone(r)
		m[i] ^= 1
		if _, e := Verify(imprint, m, b); e == nil {
			t.Fatalf("accepted changed receipt byte %d", i)
		}
	}
	for _, i := range []int{0, 1500, len(b) - 1} {
		m := bytes.Clone(b)
		m[i] ^= 1
		if _, e := Verify(imprint, r, m); e == nil {
			t.Fatalf("accepted changed certificate byte %d", i)
		}
	}
	if _, e := Verify(imprint, r[1:], b); e == nil {
		t.Fatal("truncated receipt")
	}
	if _, e := Verify(imprint, r, append(bytes.Clone(b), 0)); e == nil {
		t.Fatal("noncanonical bundle")
	}
	if _, e := Verify(imprint, r, make([]byte, MaxBundleSize+1)); e == nil {
		t.Fatal("oversized bundle")
	}
	if _, _, e := compact(body, imprint, big.NewInt(2)); e == nil {
		t.Fatal("nonce replay")
	}
	imprint[0] ^= 1
	if _, e := Verify(imprint, r, b); e == nil {
		t.Fatal("imprint replay")
	}
	if _, _, e := compact(body, imprint, nonce); e == nil {
		t.Fatal("wrong imprint")
	}
}

func TestMalformedReply(t *testing.T) {
	body, h, n := sample(t)
	for _, v := range [][]byte{nil, body[:len(body)-1], append(bytes.Clone(body), 0), make([]byte, maxReply+1)} {
		if _, _, err := compact(v, h, n); err == nil {
			t.Fatal("accepted malformed reply")
		}
	}
	for _, i := range []int{8, 20, 76, 100, 183, 1221, 3132, len(body) - 700, len(body) - 1} {
		b := bytes.Clone(body)
		b[i] ^= 1
		if _, _, err := compact(b, h, n); err == nil {
			t.Fatalf("accepted changed reply byte %d", i)
		}
	}
}

type mockTransport func(*http.Request) (*http.Response, error)

func (f mockTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientAndNonceBinding(t *testing.T) {
	b, h, n := sample(t)
	for _, c := range []*http.Client{nil, {}} {
		if _, _, err := Request(t.Context(), c, h); err == nil {
			t.Fatal("allowed fallback client")
		}
	}
	var previous *big.Int
	for _, status := range []int{http.StatusOK, http.StatusTemporaryRedirect, http.StatusServiceUnavailable} {
		calls := 0
		c := &http.Client{Transport: mockTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if calls != 1 || r.Method != "POST" || r.URL.String() != endpoint || r.Header.Get("Content-Type") != "application/timestamp-query" {
				t.Fatal("request or redirect")
			}
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			var q query
			if extra, err := asn1.Unmarshal(data, &q); err != nil || len(extra) != 0 || q.Version != 1 || !q.CertReq || !q.Message.Algorithm.Algorithm.Equal(oid256) || !bytes.Equal(q.Message.Digest, h[:]) || q.Nonce.Sign() <= 0 || q.Nonce.Cmp(n) == 0 || (previous != nil && previous.Cmp(q.Nonce) == 0) {
				t.Fatal("invalid query or nonce")
			}
			previous = q.Nonce
			return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/timestamp-reply"}, "Location": {"https://invalid.example/"}}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
		})}
		if _, _, err := Request(t.Context(), c, h); err == nil || calls != 1 {
			t.Fatal("unexpected acceptance of replay or redirect")
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	body, h, n := sample(b)
	r, certs, err := compact(body, h, n)
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := Verify(h, r, certs); err != nil {
			b.Fatal(err)
		}
	}
}

// Both network replies and peer-supplied compact proofs are untrusted.
func FuzzTimestampParser(f *testing.F) {
	body, h, n := sample(f)
	record, chain, err := compact(body, h, n)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(body)
	f.Add([]byte{0x30, 0x00})
	f.Add(record)
	f.Add(chain)
	f.Fuzz(func(t *testing.T, v []byte) {
		if r, b, e := compact(v, h, n); e == nil {
			if _, e = Verify(h, r, b); e != nil {
				t.Fatal("compact succeeded but verification failed")
			}
		}
		_, _ = Verify(h, v, chain)
		_, _ = Verify(h, record, v)
	})
}
