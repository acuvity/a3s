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

package importing

import (
	"fmt"

	"go.acuvity.ai/elemental"
)

type config struct {
	transientValidationDelegated bool
}

// An Option configures Import.
type Option func(*config)

// OptionTransientValidationDelegated skips the transient validation, for
// manipulators writing through the API, which validates the objects.
func OptionTransientValidationDelegated() Option {
	return func(c *config) {
		c.transientValidationDelegated = true
	}
}

func (c config) validateTransient(obj elemental.Identifiable) error {

	if c.transientValidationDelegated {
		return nil
	}

	tv, ok := obj.(elemental.TransientValidator)
	if !ok {
		return nil
	}

	if err := tv.ValidateTransient(nil); err != nil {
		return fmt.Errorf("invalid %s '%s': %w", obj.Identity().Name, objectName(obj), err)
	}

	return nil
}

func objectName(obj elemental.Identifiable) string {

	if as, ok := obj.(elemental.AttributeSpecifiable); ok {
		if name, ok := as.ValueForAttribute("name").(string); ok && name != "" {
			return name
		}
	}

	return obj.Identifier()
}
