package api

import (
	"fmt"
	"testing"
	"time"
)

func TestValidateCIDR(t *testing.T) {
	type args struct {
		attribute string
		network   string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"10.0.1.0/24",
				}
			},
			false,
			nil,
		},
		{
			"invalid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"10.0.1.024",
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a CIDR"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
		{
			"empty cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a CIDR"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateCIDR(tArgs.attribute, tArgs.network)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateCIDR error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateCIDROptional(t *testing.T) {
	type args struct {
		attribute string
		network   string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"10.0.1.0/24",
				}
			},
			false,
			nil,
		},
		{
			"invalid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"10.0.1.024",
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a CIDR"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
		{
			"empty cidr",
			func(*testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateCIDROptional(tArgs.attribute, tArgs.network)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateCIDROptional error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateCIDRList(t *testing.T) {
	type args struct {
		attribute string
		networks  []string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{"10.0.1.0/24", "11.0.1.0/24"},
				}
			},
			false,
			nil,
		},
		{
			"invalid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{"10.0.1.0/24", "11.0.1.024"},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a CIDR"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
		{
			"empty cidr",
			func(*testing.T) args {
				return args{
					"attr",
					nil,
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must not be empty"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateCIDRList(tArgs.attribute, tArgs.networks)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateCIDRList error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateCIDRListOptional(t *testing.T) {
	type args struct {
		attribute string
		networks  []string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{"10.0.1.0/24", "11.0.1.0/24"},
				}
			},
			false,
			nil,
		},
		{
			"invalid cidr",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{"10.0.1.0/24", "11.0.1.024"},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a CIDR"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err)
					t.Fail()
				}
			},
		},
		{
			"empty cidr",
			func(*testing.T) args {
				return args{
					"attr",
					nil,
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateCIDRListOptional(tArgs.attribute, tArgs.networks)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateCIDRListOptional error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateTagsExpression(t *testing.T) {
	type args struct {
		attribute  string
		expression [][]string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"empty tag expression",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{},
				}
			},
			false,
			nil,
		},
		{
			"half empty tag expression",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{nil, nil},
				}
			},
			false,
			nil,
		},
		{
			"nil tag expression",
			func(*testing.T) args {
				return args{
					"attr",
					nil,
				}
			},
			false,
			nil,
		},
		{
			"valid tag expression",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"a=a", "b=b"}, {"c=c"}},
				}
			},
			false,
			nil,
		},
		{
			"too long tag expression",
			func(*testing.T) args {
				long := make([]byte, 1025)
				return args{
					"attr",
					[][]string{{string(long), "b=b"}, {"c=c"}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := fmt.Sprintf("error 422 (a3s): Validation Error: '%s' must be less than 1024 bytes", make([]byte, 1025))
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"invalid tag expression",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"aa", "b=b"}, {"c=c"}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'aa' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"double equal",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"a=b=c"}},
				}
			},
			false,
			nil,
		},
		{
			"space before first equal",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"a =b=c"}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'a =b=c' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"space after first equal",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"a= b=c"}},
				}
			},
			false,
			nil,
		},
		{
			"missing key",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"=c"}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '=c' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"missing value",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"a="}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'a=' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"only equal",
			func(*testing.T) args {
				return args{
					"attr",
					[][]string{{"="}},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '=' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},

		{
			"valid subject",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"@auth:realm=certificate", "@auth:claim=a"},
						{"@auth:realm=vince", "@auth:claim=a", "@auth:claim=b"},
					},
				}
			},
			false,
			nil,
		},
		{
			"broken tag with no equal",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"@auth:realm=saml", "@auth:claim"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '@auth:claim' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"broken tag with no value",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"@auth:realm=saml", "@auth:claim="},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '@auth:claim=' must contain at least one '=' symbol separating two valid words"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with leading spaces",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{" leading=space"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: ' leading=space' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with trailing spaces",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"trailing=space "},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'trailing=space ' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with leading tab",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"\tleading=space"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '\tleading=space' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with trailing spaces",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"trailing=space\t"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'trailing=space\t' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with leading CR",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"\nleading=space"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: '\nleading=space' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
		{
			"tag with trailing CR",
			func(*testing.T) args {
				return args{
					"subject",
					[][]string{
						{"trailing=space\r"},
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: 'trailing=space\r' must not contain any leading or trailing spaces"
				if err.Error() != wanted {
					t.Logf("wanted %s but got %s", wanted, err.Error())
					t.Fail()
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateTagsExpression(tArgs.attribute, tArgs.expression)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateTagsExpression error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidatePEM(t *testing.T) {
	type args struct {
		attribute string
		pemdata   string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			"nothing set",
			args{
				"pem",
				``,
			},
			false,
		},
		{
			"valid single PEM",
			args{
				"pem",
				`-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoTCXNlcGhpcm90aDEUMBIGA1UEAxMLYXV0b21hdGlvbnMw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASxKA9vbyk7FXXlOCi0kTKLVne/mK8o
ZQDPRcehze0EMwTAR5loNahC19hQtExCi64fmI3QCcrEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----`,
			},
			false,
		},
		{
			"valid multiple PEM",
			args{
				"pem",
				`-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoTCXNlcGhpcm90aDEUMBIGA1UEAxMLYXV0b21hdGlvbnMw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASxKA9vbyk7FXXlOCi0kTKLVne/mK8o
ZQDPRcehze0EMwTAR5loNahC19hQtExCi64fmI3QCcrEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoTCXNlcGhpcm90aDEUMBIGA1UEAxMLYXV0b21hdGlvbnMw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASxKA9vbyk7FXXlOCi0kTKLVne/mK8o
ZQDPRcehze0EMwTAR5loNahC19hQtExCi64fmI3QCcrEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----
`,
			},
			false,
		},
		{
			"invalid single PEM",
			args{
				"pem",
				`-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoT ----NOT PEM---- I3QCcrEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----`,
			},
			true,
		},
		{
			"invalid multiple PEM",
			args{
				"pem",
				`-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoTCXNlcGhpcm90aDEUMBIGA1UEAxMLYXV0b21hdGlvbnMw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASxKA9vbyk7FXXlOCi0kTKLVne/mK8o
ZQDPRcehze0EMwTAR5loNahC19hQtExCi64fmI3QCcrEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBpDCCAUmgAwIBAgIQDbXKAZzk9RjcNSGMsWke1zAKBggqhkjOPQQDAjBGMRAw
DgYDVQQKEwdBcG9yZXRvMQ8wDQYDVQQLEwZhcG9tdXgxITAfBgNVBAMTGEFwb211
eCBQdWJsaWMgU2lnbmluZyBDQTAeFw0xOTAxMjQyMjQ3MjlaFw0yODEyMDIyMjQ3
MjlaMCoxEjAQBgNVBAoTCXNlcGhpcm90aDEUMBIGA1UEAxMLYXV0b21hdGlvbnMw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASxKA9vbyk7FXXlOCi0kTKLVne/mK8o
ZQDPRcehze0EMwTAR5     ----NOT PEM----   crEGH9ycUoITYPgozUwMzAO
BgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDAYDVR0TAQH/BAIw
ADAKBggqhkjOPQQDAgNJADBGAiEAm1u2T1vRooIy3rd0BmBSAa6WR6BtHl9nDbGN
1ZM+SgsCIQDu4R6OziiWbRdn50bneZT5qPO+07ALY5m4DG96VyCaQw==
-----END CERTIFICATE-----
`,
			},
			true,
		},
		{
			"invalid single line PEM",
			args{"pem", `-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCrBrHNzHjnUx5j cvfDKnGI8hQFcDWNSDUPymPvLEGMySE44guZICHwSmL4OTOLbAshWDkSUrzXD7L4 3yZmDX2h8gWbeiMidyR6H99bnQM2M48TYd3W93cVmt509/HXUiBIT4FIr3p+QY+a aMs70hetpvGWOTd2jisJXDOSRCtZankHiI7EXPNQp0LW/tQU4sRLBFR5QaPZP8wa t/NbUH0adlGOHeInQyuJwa4GgABlA/bkY010afTvFLdXhPsuXe/QUVT92pCuUAZb tbCC84nVSgUe8eMLZIbaTxXITNjmmKmZth8R7JSDtZROvdo6QH549Ps7HEymj9CZ WKjLso87AgMBAAECggEAGxnr+g8r8jLh2WOCBHtzff59ErbgcuYdgRuSxiHutJG4 rIFm0hndQZfKuB1PCt8Q98nkUqrUFtumLOQmUGdUiwxFkYjYtsuczFIZpwmp/8r1 d15Q9ObGXaDqyIFJNv7iHmNO5YbnyR24KlaZ11MTAnxhGGuHsPHquvMmjvKI0K8Z V3daDB2JY6NCr1JLu99O3Msbd4Avhi8z7bSWWwweKy5tGXA7w2J1Jra115/os68x 24VeUa7TN2+EuJ7pEfMrs0XqkLOPlQe3y3kxlwfr8Aotjg0kb0hPDtXPtpuqCqCH AWR3Gfqy7rd8FUjKmfN6s/tbg254Vc9dHubahQhwEQKBgQDdy6RyhLBXlEwuKc9L u7DhNLXaKGZMhR4IqneLFYHg12eICVjOTx3f4tVHY22HFK5aLra8o0g+DgzQrx8x XDhqaWma+bhLHeALl5i2eCkzXRFJOhkYKAMZryV32qBhYTmzA7117BuRpV04kgzi c+I2AW4NLyqBu6RHtRa89i88EQKBgQDFZrVZEhXJuatWzssF0+7ZJXembe/DdAc4 YPngYhxUB0pJY3E7YHQhlOhFRLIKhyGKe8XJgf7sMAeyId0w3iIUIlUsxyhbh5rp rKZ3ucJ4jdZY4ivoArSVuj7p7ZLyHgz0sJDdnAudrh1CbkbiChkII15eFZ/V2O2w cv9Ch1fSiwKBgF+xoT4Xqc3fmg7A00Ols2c3Ss7ZZ2nUdWTfx7wmh2bvCShUgBBj akxSnhqy92q0rZUTWpyBBoZfoX/YTukJFP40hO/slmsydJwLyEPSDFSw7uhdPL6D ZPML8mqH1XKudCqcjn32ZN6uLk5eFVkPDqamb0kY9IoM35BgvXLB9RdBAoGBAKza WhQLtQ52SaVy4O5SfUSh/Vq7y4Z/1E63BDdKUfn2hEMtE5rlw+sgBB+bnrd/SoyE A1aHQV06VZLS+mfvKzIsOh9CqYE0hh72MrKF89cyhC5CpiW8MLsnYi3e/ZyLWdbt wXx8RuOk8jQYcnM+Wlr49Yo3L0XHdaLbn892yh0vAoGACEl37kbiN7R+bQ1cbfj/ B9NSTax8txGrqLBMiG/R/ChFT3G3ojSriVh7/tkC37pN8tPVpdZ7TifJxLEJDKIH IQcWn4Z9iJLLBhKlC/BcNKIwiowDIb0WRtJ1QZuJDQ3FeCJNDy+IUYI1TBD4HqS8 JtrSQwsNZqVm9iGvxU7ZbkU= -----END PRIVATE KEY-----`},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidatePEM(tt.args.attribute, tt.args.pemdata); (err != nil) != tt.wantErr {
				t.Errorf("ValidatePEM() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateIssue(t *testing.T) {
	type args struct {
		iss *Issue
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"test token missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeA3S,
						InputA3S:   nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test token present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeA3S,
						InputA3S:   &IssueA3S{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test remote token missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType:     IssueSourceTypeRemoteA3S,
						InputRemoteA3S: nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test refresh token with a3s source",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeA3S,
						InputA3S:   &IssueA3S{},
						TokenType:  IssueTokenTypeRefresh,
					},
				}
			},
			true,
			nil,
		},
		{
			"test remote token present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType:     IssueSourceTypeRemoteA3S,
						InputRemoteA3S: &IssueRemoteA3S{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test aws missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeAWS,
						InputAWS:   nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test aws present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeAWS,
						InputAWS:   &IssueAWS{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test ldap missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeLDAP,
						InputLDAP:  nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test ldap present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeLDAP,
						InputLDAP:  &IssueLDAP{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test gcp missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeGCP,
						InputGCP:   nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test gcp present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeGCP,
						InputGCP:   &IssueGCP{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test azure missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeAzure,
						InputAzure: nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test azure present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeAzure,
						InputAzure: &IssueAzure{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test entra missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeEntra,
						InputEntra: nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test entra present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeEntra,
						InputEntra: &IssueEntra{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test oidc missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeOIDC,
						InputOIDC:  nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test oidc present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeOIDC,
						InputOIDC:  &IssueOIDC{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test http missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeHTTP,
						InputHTTP:  nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test http present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeHTTP,
						InputHTTP:  &IssueHTTP{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test saml missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeSAML,
						InputHTTP:  nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test saml present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType: IssueSourceTypeSAML,
						InputSAML:  &IssueSAML{},
					},
				}
			},
			false,
			nil,
		},
		{
			"test oauth2 missing",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType:  IssueSourceTypeOAuth2,
						InputOAuth2: nil,
					},
				}
			},
			true,
			nil,
		},
		{
			"test oauth2 present",
			func(*testing.T) args {
				return args{
					&Issue{
						SourceType:  IssueSourceTypeOAuth2,
						InputOAuth2: &IssueOAuth2{},
					},
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateIssue(tArgs.iss)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateIssue error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateDuration(t *testing.T) {
	type args struct {
		attribute string
		duration  string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid",
			func(*testing.T) args {
				return args{
					"attr",
					"10s",
				}
			},
			false,
			nil,
		},
		{
			"invalid",
			func(*testing.T) args {
				return args{
					"attr",
					"dog",
				}
			},
			true,
			nil,
		},
		{
			"empty",
			func(*testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateDuration(tArgs.attribute, tArgs.duration)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateDuration error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidatePositiveDuration(t *testing.T) {
	tests := []struct {
		name     string
		duration string
		wantErr  bool
	}{
		{"valid", "10s", false},
		{"empty", "", false},
		{"invalid", "frog", true},
		{"zero", "0s", true},
		{"negative", "-1h", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidatePositiveDuration("attr", tt.duration)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidatePositiveDuration error = %v, wantErr: %t", err, tt.wantErr)
			}

			if err != nil {
				wanted := "error 422 (a3s): Validation Error: Attribute 'attr' must be a positive duration"
				if err.Error() != wanted {
					t.Fatalf("wanted %s but got %s", wanted, err)
				}
			}
		})
	}
}

func TestValidateHostname(t *testing.T) {
	type args struct {
		attribute string
		h         string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid hostname",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duosecurity.com",
				}
			},
			false,
			nil,
		},
		{
			"valid federal hostname",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duofederal.com",
				}
			},
			false,
			nil,
		},
		{
			"valid hostname with port",
			func(t *testing.T) args {
				return args{
					"attr",
					"127.0.0.1:8443",
				}
			},
			false,
			nil,
		},
		{
			"empty",
			func(t *testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			false,
			nil,
		},
		{
			"with https scheme",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://api-xxxxxxxx.duosecurity.com",
				}
			},
			true,
			nil,
		},
		{
			"with http scheme",
			func(t *testing.T) args {
				return args{
					"attr",
					"http://api-xxxxxxxx.duosecurity.com",
				}
			},
			true,
			nil,
		},
		{
			"with trailing slash",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duosecurity.com/",
				}
			},
			true,
			nil,
		},
		{
			"with path",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duosecurity.com/admin/v1",
				}
			},
			true,
			nil,
		},
		{
			"with query",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duosecurity.com?a=b",
				}
			},
			true,
			nil,
		},
		{
			"with user info",
			func(t *testing.T) args {
				return args{
					"attr",
					"user@api-xxxxxxxx.duosecurity.com",
				}
			},
			true,
			nil,
		},
		{
			"with space",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx .duosecurity.com",
				}
			},
			true,
			nil,
		},
		{
			"invalid port",
			func(t *testing.T) args {
				return args{
					"attr",
					"api-xxxxxxxx.duosecurity.com:abc",
				}
			},
			true,
			nil,
		},
		{
			"port only",
			func(t *testing.T) args {
				return args{
					"attr",
					":8443",
				}
			},
			true,
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateHostname(tArgs.attribute, tArgs.h)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateHostname error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateURL(t *testing.T) {
	type args struct {
		attribute string
		u         string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid url",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://toto.com",
				}
			},
			false,
			nil,
		},
		{
			"invalid url",
			func(t *testing.T) args {
				return args{
					"attr",
					"wesh",
				}
			},
			true,
			nil,
		},
		{
			"empty",
			func(t *testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			false,
			nil,
		},
		{
			"invalid url 3",
			func(t *testing.T) args {
				return args{
					"attr",
					"http##dd%",
				}
			},
			true,
			nil,
		},
		{
			"non-web scheme is valid structure",
			func(t *testing.T) args {
				return args{
					"attr",
					"ftp://what.com",
				}
			},
			false,
			nil,
		},
		{
			"custom scheme is valid structure",
			func(t *testing.T) args {
				return args{
					"attr",
					"cursor://what.com",
				}
			},
			false,
			nil,
		},
		{
			"scheme but no hostname",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://",
				}
			},
			true,
			nil,
		},
		{
			"relative path, no scheme",
			func(t *testing.T) args {
				return args{
					"attr",
					"/foo/bar",
				}
			},
			true,
			nil,
		},
		{
			"scheme-relative url (missing scheme)",
			func(t *testing.T) args {
				return args{
					"attr",
					"//example.com/path",
				}
			},
			true,
			nil,
		},
		{
			"url with port, path, query and fragment",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://example.com:8443/path?q=1#frag",
				}
			},
			false,
			nil,
		},
		{
			"ipv4 host",
			func(t *testing.T) args {
				return args{
					"attr",
					"http://127.0.0.1:8080",
				}
			},
			false,
			nil,
		},
		{
			"ipv6 host",
			func(t *testing.T) args {
				return args{
					"attr",
					"http://[::1]:8080",
				}
			},
			false,
			nil,
		},
		{
			"control character in url",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://exa\nmple.com",
				}
			},
			true,
			nil,
		},
		{
			"whitespace only",
			func(t *testing.T) args {
				return args{
					"attr",
					"   ",
				}
			},
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateURL(tArgs.attribute, tArgs.u)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateURL error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}
func TestValidateWebSchemeURL(t *testing.T) {
	type args struct {
		attribute string
		u         string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid https",
			func(t *testing.T) args {
				return args{
					"attr",
					"https://toto.com",
				}
			},
			false,
			nil,
		},
		{
			"valid http",
			func(t *testing.T) args {
				return args{
					"attr",
					"http://toto.com",
				}
			},
			false,
			nil,
		},
		{
			"valid ws",
			func(t *testing.T) args {
				return args{
					"attr",
					"ws://toto.com",
				}
			},
			false,
			nil,
		},
		{
			"valid wss",
			func(t *testing.T) args {
				return args{
					"attr",
					"wss://toto.com",
				}
			},
			false,
			nil,
		},
		{
			"empty is allowed",
			func(t *testing.T) args {
				return args{
					"attr",
					"",
				}
			},
			false,
			nil,
		},
		{
			"invalid scheme (ftp)",
			func(t *testing.T) args {
				return args{
					"attr",
					"ftp://what.com",
				}
			},
			true,
			nil,
		},
		{
			"missing scheme",
			func(t *testing.T) args {
				return args{
					"attr",
					"toto.com",
				}
			},
			true,
			nil,
		},
		{
			"unparseable url",
			func(t *testing.T) args {
				return args{
					"attr",
					"http##dd%",
				}
			},
			true,
			nil,
		},
		{
			"scheme is case-insensitive",
			func(t *testing.T) args {
				return args{
					"attr",
					"HTTPS://toto.com",
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateWebSchemeURL(tArgs.attribute, tArgs.u)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateWebSchemeURL error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateFilters(t *testing.T) {
	type args struct {
		attribute string
		values    []string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T)
	}{
		{
			"valid filters",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{
						`namespace == /my/ns and name == corp`,
						`namespace == /partner and name == login`,
					},
				}
			},
			false,
			nil,
		},
		{
			"invalid filter",
			func(*testing.T) args {
				return args{
					"attr",
					[]string{
						`namespace ==`,
					},
				}
			},
			true,
			func(err error, t *testing.T) {
				wanted := "error 422 (a3s): Validation Error: invalid filter:"
				if err == nil || len(err.Error()) < len(wanted) || err.Error()[:len(wanted)] != wanted {
					t.Logf("wanted prefix %s but got %v", wanted, err)
					t.Fail()
				}
			},
		},
		{
			"empty list",
			func(*testing.T) args {
				return args{
					"attr",
					nil,
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateFilters(tArgs.attribute, tArgs.values)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateFilters error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateSAMLSource(t *testing.T) {
	type args struct {
		source *SAMLSource
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"nothing is set",
			func(*testing.T) args {
				return args{
					&SAMLSource{},
				}
			},
			true,
			nil,
		},

		{
			"metadata URL is set",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPMetadataURL: "https://coucou.com",
					},
				}
			},
			false,
			nil,
		},
		{
			"metadata URL is set",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPMetadataURL: "https://coucou.com",
						IDPMetadata:    "coucou",
					},
				}
			},
			true,
			nil,
		},
		{
			"metadata is set",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPMetadata: "hello",
					},
				}
			},
			false,
			nil,
		},

		{
			"metadata is not set but all other fields are",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPURL:         "https://url.com",
						IDPIssuer:      "issuer",
						IDPCertificate: "this is a cert, trust me",
					},
				}
			},
			false,
			nil,
		},
		{
			"metadata is not set and we miss IDPURL",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPIssuer:      "issuer",
						IDPCertificate: "this is a cert, trust me",
					},
				}
			},
			true,
			nil,
		},
		{
			"metadata is not set and we miss IDPIssuer",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPURL:         "https://url.com",
						IDPCertificate: "this is a cert, trust me",
					},
				}
			},
			true,
			nil,
		},
		{
			"metadata is not set and we miss IDPCertificate",
			func(*testing.T) args {
				return args{
					&SAMLSource{
						IDPURL:    "https://url.com",
						IDPIssuer: "issuer",
					},
				}
			},
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateSAMLSource(tArgs.source)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateSAMLSource error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateKeys(t *testing.T) {
	type args struct {
		attribute string
		keys      []string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"ok",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{"a", "b"},
				}
			},
			false,
			nil,
		},
		{
			"empty",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{},
				}
			},
			false,
			nil,
		},
		{
			"nil",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      nil,
				}
			},
			false,
			nil,
		},
		{
			"leading",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{"ok", " ba"},
				}
			},
			true,
			nil,
		},
		{
			"trailing",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{"ok", "ba "},
				}
			},
			true,
			nil,
		},
		{
			"leading & trailing",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{"ok", " ba "},
				}
			},
			true,
			nil,
		},
		{
			"middle",
			func(*testing.T) args {
				return args{
					attribute: "attr",
					keys:      []string{"ok", "b a"},
				}
			},
			false,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateKeys(tArgs.attribute, tArgs.keys)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateKeys error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateCert(t *testing.T) {
	type args struct {
		attribute string
		pemdata   string
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"valid pem, valid data",
			func(*testing.T) args {
				return args{
					"attr",
					`-----BEGIN CERTIFICATE-----
MIIBgjCCASmgAwIBAgIRAJtyXGjAVE1VvavbIKrYhD8wCgYIKoZIzj0EAwIwITEf
MB0GA1UEAxMWQWN1bXV4OiBBUEkgQ2xpZW50cyBDQTAeFw0yNDEwMzExODE2MzVa
Fw0zNDA5MDkxODE2MzVaMCExHzAdBgNVBAMTFkFjdW11eDogQVBJIENsaWVudHMg
Q0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAS5ruDOr+PUcHRXo8sOR2EVlFQ4
SMwaGIVzO2PGg9rxPI8LMYx6xEqSs914GFrWwInRM+EW0e3jOthB8S/QcohLo0Iw
QDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUt46G
s8WrA9pqnfcfN4rj8pEz1dwwCgYIKoZIzj0EAwIDRwAwRAIgSJX5AstXwXIq1xz0
+0JCZXwzt5y3/2/zhBa/dDxT5yoCIBzZJ8lFhx/HGwzxCz0TcWGvrPp+CDrtMrwU
dyoZtyhx
-----END CERTIFICATE-----`,
				}
			},
			false,
			nil,
		},
		{
			"valid pem, invalid data",
			func(*testing.T) args {
				return args{
					"attr",
					`-----BEGIN CERTIFICATE-----
MIIDdTCCAl2gAwIBAgIUFyFe3Ymt07s9Rp8U4OzFOKrQKyQwDQYJKoZIhvcNAQEL
BQAwTDEgMB4GA1UEAwwXRXhhbXBsZSBDQSBSb290IENlcnRpZmljYXRlMRQwEgYD
VQQKDAtFeGFtcGxlIEx0ZDEQMA4GA1UEBwwHQW55dG93bjELMAkGA1UEBhMCVVMw
HhcNMjQwMTAxMDAwMDAwWhcNMzQwMTAxMDAwMDAwWjBMMSAwHgYDVQQDDBdFeGFt
cGxlIENBIFJvb3QgQ2VydGlmaWNhdGUxFDASBgNVBAoMC0V4YW1wbGUgTHRkMRAw
DgYDVQQHDAdBbnl0b3duMQswCQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQAD
ggEPADCCAQoCggEBALqgdoTu8Xz5hpi5N0S3BqgO3mxWZbWlB6x1EmXc+P04SkZ6
yK2eBnNHR4dFlc6nJ+0mHix2Ap4oSbGJwuMve3SFi75WgK4M9LQvUJ9Y+VDrfA7X
NN6kT5x6YbctRzu3He8KkYJzHbI8G6dIvgyAjZ56SWWbEwrvRZCrvK9crR6JQ20G
M8wJ7fXX7HTPQaTIcAiGh5zti6d3wnmvK+6dVfPyCEQacIV7eqIp3N2Lz2SuCTh1
O8C8RmCYO8AdxlJ6KScAGhf4tNzA2u2Cg1TT8t6nJDcNWGX3lN2aZC4V2KM2sfvL
d3HhZAIuQ87lqgrsAqZiwlWkZw4U8JZYt4T+ab8CAwEAAaNTMFEwHQYDVR0OBBYE
FFfX0fK6frXhN2uLADyD9a8Z2FZgMB8GA1UdIwQYMBaAFFfX0fK6frXhN2uLADyD
9a8Z2FZgMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAGe4DpaE
Wrq9cWOnN6D4zJ8aNrx1xjhrIlDZ80oYfx3mC3RjMGVY9w8P7HUBk8dcNz0/X+tg
ys7LBx04wX0/dz8tfh0d1WBxQ2km7rV7OG0n6v2J2bK2d9Wj4HMG5kxU5asxehR0
aU9f3o0Ep4AxxhLqZnzdEq72Jg3u05T0dVxMeTf5vdtSAmvKHzmS2Dw/fx2PQ8Yr
pxduKktq6+UilnE/0Xl0VrKcUhQ6KjRFWtk1YxNqD2hx8q05A/0X8xiqKxtXwKhw
Psk8AtmHD8Tg/6jZgkKxv7s3Id9pG7FO0ZSyZ3x3km8Y8D6wqBNgqF5Y7Q4ONRnv
6aF1HPn1o8Q=
-----END CERTIFICATE-----`,
				}
			},
			true,
			nil,
		},
		{
			"invalid pem",
			func(*testing.T) args {
				return args{
					"attr",
					`oh noes!`,
				}
			},
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateCert(tArgs.attribute, tArgs.pemdata)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateCert error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateRevocation(t *testing.T) {
	type args struct {
		rev *Revocation
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"empty revovation",
			func(*testing.T) args {
				return args{
					rev: &Revocation{},
				}
			},
			true,
			nil,
		},
		{
			"tokenid set",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID: "set",
					},
				}
			},
			false,
			nil,
		},
		{
			"subject set",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						Subject: [][]string{{"a"}},
					},
				}
			},
			false,
			nil,
		},
		{
			"subject and tokenid set",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID: "set",
						Subject: [][]string{{"a"}},
					},
				}
			},
			true,
			nil,
		},
		{
			"subject and tokenid set",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID: "set",
						Subject: [][]string{{"a"}},
					},
				}
			},
			true,
			nil,
		},
		{
			"both issuedBefore and issuedBeforeRel set ",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID:         "set",
						IssuedBefore:    time.Now(),
						IssuedBeforeRel: "30s",
					},
				}
			},
			true,
			nil,
		},
		{
			"both activeAfter and activeAfterRel set ",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID:        "set",
						ActiveAfter:    time.Now(),
						ActiveAfterRel: "30s",
					},
				}
			},
			true,
			nil,
		},
		{
			"both expiration and expirationRel set ",
			func(*testing.T) args {
				return args{
					rev: &Revocation{
						TokenID:       "set",
						Expiration:    time.Now(),
						ExpirationRel: "30s",
					},
				}
			},
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateRevocation(tArgs.rev)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateRevocation error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}

func TestValidateMTLSSource(t *testing.T) {
	type args struct {
		source *MTLSSource
	}
	tests := []struct {
		name string
		args func(t *testing.T) args

		wantErr    bool
		inspectErr func(err error, t *testing.T) //use for more precise error evaluation after test
	}{
		{
			"x509 nothing set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode: MTLSSourceClaimsRetrievalModeX509,
					},
				}
			},
			false,
			nil,
		},
		{
			"x509 okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:        MTLSSourceClaimsRetrievalModeX509,
						OktaApplicationCredentials: &MTLSSourceOkta{},
					},
				}
			},
			true,
			nil,
		},
		{
			"x509 entra set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeX509,
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},
		{
			"x509 entra and okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeX509,
						OktaApplicationCredentials:  &MTLSSourceOkta{},
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},

		{
			"Entra nothing set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode: MTLSSourceClaimsRetrievalModeEntra,
					},
				}
			},
			true,
			nil,
		},
		{
			"Entra okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:        MTLSSourceClaimsRetrievalModeEntra,
						OktaApplicationCredentials: &MTLSSourceOkta{},
					},
				}
			},
			true,
			nil,
		},
		{
			"entra entra set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeEntra,
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			false,
			nil,
		},
		{
			"entra entra and okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeEntra,
						OktaApplicationCredentials:  &MTLSSourceOkta{},
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},

		{
			"Okta nothing set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode: MTLSSourceClaimsRetrievalModeOkta,
					},
				}
			},
			true,
			nil,
		},
		{
			"Okta okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:        MTLSSourceClaimsRetrievalModeOkta,
						OktaApplicationCredentials: &MTLSSourceOkta{},
					},
				}
			},
			false,
			nil,
		},
		{
			"Okta entra set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeOkta,
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},
		{
			"Okta entra and okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:         MTLSSourceClaimsRetrievalModeOkta,
						OktaApplicationCredentials:  &MTLSSourceOkta{},
						EntraApplicationCredentials: &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},
		{
			"Okta google set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeOkta,
						OktaApplicationCredentials:            &MTLSSourceOkta{},
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
					},
				}
			},
			true,
			nil,
		},

		{
			"GoogleWorkspace nothing set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode: MTLSSourceClaimsRetrievalModeGoogleWorkspace,
					},
				}
			},
			true,
			nil,
		},
		{
			"GoogleWorkspace google set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeGoogleWorkspace,
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
					},
				}
			},
			false,
			nil,
		},
		{
			"GoogleWorkspace entra set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeGoogleWorkspace,
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
						EntraApplicationCredentials:           &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},
		{
			"GoogleWorkspace okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeGoogleWorkspace,
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
						OktaApplicationCredentials:            &MTLSSourceOkta{},
					},
				}
			},
			true,
			nil,
		},
		{
			"x509 google set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeX509,
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
					},
				}
			},
			true,
			nil,
		},
		{
			"Entra google set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeEntra,
						EntraApplicationCredentials:           &MTLSSourceEntra{},
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
					},
				}
			},
			true,
			nil,
		},

		{
			"CiscoDuo nothing set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode: MTLSSourceClaimsRetrievalModeCiscoDuo,
					},
				}
			},
			true,
			nil,
		},
		{
			"CiscoDuo ciscoduo set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeCiscoDuo,
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
					},
				}
			},
			false,
			nil,
		},
		{
			"CiscoDuo entra set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeCiscoDuo,
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
						EntraApplicationCredentials:    &MTLSSourceEntra{},
					},
				}
			},
			true,
			nil,
		},
		{
			"CiscoDuo google set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeCiscoDuo,
						CiscoDuoApplicationCredentials:        &MTLSSourceCiscoDuo{},
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
					},
				}
			},
			true,
			nil,
		},
		{
			"CiscoDuo okta set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeCiscoDuo,
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
						OktaApplicationCredentials:     &MTLSSourceOkta{},
					},
				}
			},
			true,
			nil,
		},
		{
			"x509 ciscoduo set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeX509,
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
					},
				}
			},
			true,
			nil,
		},
		{
			"Entra ciscoduo set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeEntra,
						EntraApplicationCredentials:    &MTLSSourceEntra{},
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
					},
				}
			},
			true,
			nil,
		},
		{
			"Okta ciscoduo set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:            MTLSSourceClaimsRetrievalModeOkta,
						OktaApplicationCredentials:     &MTLSSourceOkta{},
						CiscoDuoApplicationCredentials: &MTLSSourceCiscoDuo{},
					},
				}
			},
			true,
			nil,
		},
		{
			"GoogleWorkspace ciscoduo set",
			func(*testing.T) args {
				return args{
					source: &MTLSSource{
						ClaimsRetrievalMode:                   MTLSSourceClaimsRetrievalModeGoogleWorkspace,
						GoogleWorkspaceApplicationCredentials: &MTLSSourceGoogle{},
						CiscoDuoApplicationCredentials:        &MTLSSourceCiscoDuo{},
					},
				}
			},
			true,
			nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tArgs := tt.args(t)

			err := ValidateMTLSSource(tArgs.source)

			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateMTLSSource error = %v, wantErr: %t", err, tt.wantErr)
			}

			if tt.inspectErr != nil {
				tt.inspectErr(err, t)
			}
		})
	}
}
