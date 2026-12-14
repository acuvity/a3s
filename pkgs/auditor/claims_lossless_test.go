package auditor

import (
	"context"
	"testing"
	"time"

	"github.com/mitchellh/mapstructure"
	"go.acuvity.ai/a3s/pkgs/api"
	"go.acuvity.ai/a3s/pkgs/notification"
	"go.acuvity.ai/bahamut"
	"go.acuvity.ai/elemental"
)

// A repeated claim key (e.g. several groups) must not be collapsed by the audit message.
func TestAuditKeepsRepeatedClaims(t *testing.T) {

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pubsub := bahamut.NewLocalPubSubClient()
	_ = pubsub.Connect(ctx)

	recv := make(chan *notification.Message, 1)
	notification.Subscribe(ctx, pubsub, NotificationAudit, func(msg *notification.Message) { recv <- msg })

	bctx := bahamut.NewContext(ctx, &elemental.Request{
		Operation: elemental.OperationCreate,
		Identity:  elemental.MakeIdentity("testName", "testCategory"),
		Namespace: "testNamespace",
	})
	bctx.SetClaims([]string{"group=a", "group=b", "email=x@y.z"})

	NewAuditor(api.Manager(), pubsub).Audit(bctx, nil)

	var msg *notification.Message
	select {
	case msg = <-recv:
	case <-time.After(time.Second):
		t.Fatal("no audit message received")
	}

	var sent *AuditMessage
	if err := mapstructure.Decode(msg.Data, &sent); err != nil {
		t.Fatalf("unable to decode audit message: %v", err)
	}

	want := []string{"group=a", "group=b", "email=x@y.z"}
	if len(sent.Claims) != len(want) {
		t.Fatalf("claims lost: got %v, want %v", sent.Claims, want)
	}
	for i := range want {
		if sent.Claims[i] != want[i] {
			t.Fatalf("claims lost: got %v, want %v", sent.Claims, want)
		}
	}
}
