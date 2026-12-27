import { Text, View } from "nsh";
import { Button } from "nsh/base";
import { createAuth } from "nsh-auth";

const auth = createAuth({
  clientId: "your-client-id",
  redirectUri: "com.example.app://callback",
});

export function SignInScreen() {
  return (
    <View>
      <Text>{auth.status()}</Text>
      <Button onPress={() => auth.signIn("microsoft").catch(() => {})}>
        Continue with Microsoft
      </Button>
    </View>
  );
}
