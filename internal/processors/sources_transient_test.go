// Copyright 2026 Proofpoint, Inc.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//     http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package processors

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	. "github.com/smartystreets/goconvey/convey"
	"go.acuvity.ai/a3s/pkgs/api"
	"go.acuvity.ai/bahamut"
	"go.acuvity.ai/elemental"
	"go.acuvity.ai/manipulate"
	"go.acuvity.ai/manipulate/maniptest"
)

type sourceProcessor interface {
	ProcessCreate(bahamut.Context) error
	ProcessUpdate(bahamut.Context) error
}

func TestSourcesProcessorsTransientValidation(t *testing.T) {

	type testCase struct {
		name      string
		processor func(manipulate.Manipulator) sourceProcessor
		without   func() elemental.Identifiable
		with      func(string) elemental.Identifiable
		secret    func(elemental.Identifiable) string
		attribute string
		stored    string
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("unable to generate key: %s", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("unable to marshal key: %s", err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))

	tests := []testCase{
		{
			name:      "ldapsource",
			processor: func(m manipulate.Manipulator) sourceProcessor { return NewLDAPSourcesProcessor(m) },
			without:   func() elemental.Identifiable { return api.NewLDAPSource() },
			with: func(s string) elemental.Identifiable {
				o := api.NewLDAPSource()
				o.BindPassword = s
				return o
			},
			secret:    func(o elemental.Identifiable) string { return o.(*api.LDAPSource).BindPassword },
			attribute: "bindPassword",
			stored:    "stored",
		},
		{
			name:      "oidcsource",
			processor: func(m manipulate.Manipulator) sourceProcessor { return NewOIDCSourcesProcessor(m) },
			without:   func() elemental.Identifiable { return api.NewOIDCSource() },
			with: func(s string) elemental.Identifiable {
				o := api.NewOIDCSource()
				o.ClientSecret = s
				return o
			},
			secret:    func(o elemental.Identifiable) string { return o.(*api.OIDCSource).ClientSecret },
			attribute: "clientSecret",
			stored:    "stored",
		},
		{
			name:      "oauth2source",
			processor: func(m manipulate.Manipulator) sourceProcessor { return NewOAuth2SourcesProcessor(m) },
			without:   func() elemental.Identifiable { return api.NewOAuth2Source() },
			with: func(s string) elemental.Identifiable {
				o := api.NewOAuth2Source()
				o.ClientSecret = s
				return o
			},
			secret:    func(o elemental.Identifiable) string { return o.(*api.OAuth2Source).ClientSecret },
			attribute: "clientSecret",
			stored:    "stored",
		},
		{
			name:      "httpsource",
			processor: func(m manipulate.Manipulator) sourceProcessor { return NewHTTPSourcesProcessor(m) },
			without:   func() elemental.Identifiable { return api.NewHTTPSource() },
			with: func(s string) elemental.Identifiable {
				o := api.NewHTTPSource()
				o.Key = s
				return o
			},
			secret:    func(o elemental.Identifiable) string { return o.(*api.HTTPSource).Key },
			attribute: "key",
			stored:    keyPEM,
		},
	}

	for _, tc := range tests {

		Convey("Given the "+tc.name+" processor", t, func() {

			m := maniptest.NewTestManipulator()

			var written elemental.Identifiable
			m.MockCreate(t, func(_ manipulate.Context, o elemental.Identifiable) error {
				written = o
				return nil
			})
			m.MockUpdate(t, func(_ manipulate.Context, o elemental.Identifiable) error {
				written = o
				return nil
			})

			p := tc.processor(m)

			bctx := bahamut.NewMockContext(context.Background())
			bctx.MockRequest = &elemental.Request{Namespace: "/ns", ObjectID: "xyz"}

			Convey("When I create it without its secret", func() {

				bctx.MockInputData = tc.without()
				err := p.ProcessCreate(bctx)

				Convey("Then it should be refused", func() {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldContainSubstring, "Attribute '"+tc.attribute+"' is required")
					So(bctx.MockTransientValidationRecorded, ShouldBeTrue)
					So(written, ShouldBeNil)
				})
			})

			Convey("When I update it without its secret and one is stored", func() {

				stored := tc.with(tc.stored)
				stored.SetIdentifier("xyz")
				bctx.SetOriginalData(stored)
				bctx.MockInputData = tc.without()

				err := p.ProcessUpdate(bctx)

				Convey("Then the stored secret should be kept", func() {
					So(err, ShouldBeNil)
					So(bctx.MockTransientValidationRecorded, ShouldBeTrue)
					So(tc.secret(written), ShouldEqual, tc.stored)
				})
			})

			Convey("When I update it without its secret and none is stored", func() {

				stored := tc.without()
				stored.SetIdentifier("xyz")
				bctx.SetOriginalData(stored)
				bctx.MockInputData = tc.without()

				err := p.ProcessUpdate(bctx)

				Convey("Then it should be refused", func() {
					So(err, ShouldNotBeNil)
					So(err.Error(), ShouldContainSubstring, "Attribute '"+tc.attribute+"' is required")
					So(written, ShouldBeNil)
				})
			})
		})
	}
}
