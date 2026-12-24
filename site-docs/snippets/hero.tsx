import { Button, Text, View } from "nsh";
import { createAuth, MemoryStore } from "nsh-auth";

const auth = createAuth({
  store: new MemoryStore(),
  providers: {
    google: {
      clientId: "client-id.apps.googleusercontent.com",
      redirectUri: "com.example.app://callback",
    },
  },
});

export function SignInScreen() {
  return (
    <View>
      <Text>{auth.status.get()}</Text>
      <Button onPress={() => auth.signIn("google")}>
        Continue with Google
      </Button>
    </View>
  );
}
