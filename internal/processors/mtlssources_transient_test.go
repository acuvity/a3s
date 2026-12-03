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
	"testing"

	. "github.com/smartystreets/goconvey/convey"
	"go.acuvity.ai/a3s/pkgs/api"
	"go.acuvity.ai/bahamut"
	"go.acuvity.ai/elemental"
	"go.acuvity.ai/manipulate"
	"go.acuvity.ai/manipulate/maniptest"
)

func TestMTLSSourcesProcessorTransientValidation(t *testing.T) {

	Convey("Given a MTLSSourcesProcessor", t, func() {

		m := maniptest.NewTestManipulator()
		var created bool
		m.MockCreate(t, func(manipulate.Context, elemental.Identifiable) error {
			created = true
			return nil
		})

		p := NewMTLSSourcesProcessor(m, nil)

		bctx := bahamut.NewMockContext(context.Background())
		bctx.MockRequest = &elemental.Request{Namespace: "/ns"}

		create := func(src *api.MTLSSource) error {
			bctx.MockInputData = src
			return p.ProcessCreate(bctx)
		}

		Convey("When the Okta private key is missing", func() {

			src := api.NewMTLSSource()
			src.ClaimsRetrievalMode = api.MTLSSourceClaimsRetrievalModeOkta
			src.OktaApplicationCredentials = api.NewMTLSSourceOkta()

			err := create(src)

			Convey("Then it should be refused and the validation recorded", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "Attribute 'privateKey' is required")
				So(bctx.MockTransientValidationRecorded, ShouldBeTrue)
				So(created, ShouldBeFalse)
			})
		})

		Convey("When the Okta private key is not a PEM", func() {

			src := api.NewMTLSSource()
			src.ClaimsRetrievalMode = api.MTLSSourceClaimsRetrievalModeOkta
			src.OktaApplicationCredentials = api.NewMTLSSourceOkta()
			src.OktaApplicationCredentials.PrivateKey = "not a pem"

			err := create(src)

			Convey("Then it should be refused by the $pem validation of the spec", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "Unable to decode PEM")
				So(created, ShouldBeFalse)
			})
		})

		Convey("When incomplete credentials are given for a mode that is not selected", func() {

			src := api.NewMTLSSource()
			src.ClaimsRetrievalMode = api.MTLSSourceClaimsRetrievalModeCiscoDuo
			src.OktaApplicationCredentials = api.NewMTLSSourceOkta()

			err := create(src)

			Convey("Then they should be validated too, before the pre write hook drops them", func() {
				So(err, ShouldNotBeNil)
				So(err.Error(), ShouldContainSubstring, "Attribute 'privateKey' is required")
				So(created, ShouldBeFalse)
			})
		})
	})
}
