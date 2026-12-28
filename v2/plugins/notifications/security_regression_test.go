package notifications

import "testing"

func TestSecurity_WebhookSSRFRefused(t *testing.T) {
	p := &Plugin{}
	for _, u := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/hook", "https://192.168.1.1/hook",
		"http://example.com/hook", "https://user:pass@example.com/hook",
	} {
		if err := p.validateWebhookURL(u); err == nil {
			t.Fatalf("webhook %q should be refused", u)
		}
	}
	if err := p.validateWebhookURL("https://example.com/hook"); err != nil {
		t.Fatalf("public https webhook refused: %v", err)
	}
}
