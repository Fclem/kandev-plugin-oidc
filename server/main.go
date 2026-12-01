// Command kandev-plugin-oidc serves the Kandev OIDC adapter over the SDK transport.
package main

import "github.com/kdlbs/kandev/pluginsdk"

func main() {
	pluginsdk.Serve(newOIDCAdapter(nil))
}
