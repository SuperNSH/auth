import { signal, View } from "nsh";
import { authConfig, ownClient, useClient } from "../auth";
import { Button } from "../ui/button";
import { Input } from "../ui/input";

export function ClientSettings() {
  const open = signal(false);
  const clientId = signal("");
  const redirectUri = signal("");
  const show = () => {
    clientId.set(ownClient() ? authConfig().clientId : "");
    redirectUri.set(authConfig().redirectUri);
    open.set(true);
  };
  const apply = () => {
    useClient({ clientId: clientId(), redirectUri: redirectUri() });
    open.set(false);
  };
  return (
    <If when={open()} else={<Button label="Use your own client ID" variant="outline" onPress={show} testID="client-settings" />}>
      {() => (
        <View class="gap-2">
          <Input
            placeholder="client ID"
            autoCapitalize="none"
            autoCorrect={false}
            testID="client-id"
            value={clientId()}
            onChange={({ value }) => clientId.set(value)}
          />
          <Input
            placeholder="redirect URI"
            autoCapitalize="none"
            autoCorrect={false}
            testID="redirect-uri"
            value={redirectUri()}
            onChange={({ value }) => redirectUri.set(value)}
          />
          <Button label="Use this client" onPress={apply} testID="use-client" />
        </View>
      )}
    </If>
  );
}
