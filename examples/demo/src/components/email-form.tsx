import { Text, View } from "nsh";
import { createForm, inputProps } from "nsh-form";
import { Input } from "../ui/input";
import { Button } from "../ui/button";
import { contact, setContact } from "../store";

function emailError(value: string): string | undefined {
  if (!value) return "Enter your email";
  if (!value.includes("@")) return "That is not an email";
  return undefined;
}

export function EmailForm() {
  const form = createForm(() => ({
    defaultValues: { email: contact() ?? "" },
    onSubmit: ({ value }) => {
      setContact(value.email.trim());
    },
  }));
  return (
    <View class="gap-2" testID="email-form">
      <Text class="text-sm font-medium text-foreground">Contact email</Text>
      <form.Field
        name="email"
        validators={{
          onChange: ({ value }) => (value && !value.includes("@") ? "That is not an email" : undefined),
          onSubmit: ({ value }) => emailError(value),
        }}
      >
        {(field) => (
          <View class="gap-2">
            <Input
              placeholder="you@example.com"
              keyboardType="email-address"
              autoCapitalize="none"
              autoCorrect={false}
              autoComplete="email"
              returnKeyType="done"
              submitBehavior="submit"
              testID="contact-email"
              invalid={field().state.meta.errors.length > 0}
              {...inputProps(field)}
            />
            <If when={field().state.meta.errors.length > 0}>
              {() => (
                <Text role="alert" class="text-sm text-destructive">
                  {String(field().state.meta.errors[0])}
                </Text>
              )}
            </If>
          </View>
        )}
      </form.Field>
      <Button label="Save email" variant="outline" onPress={() => void form.handleSubmit()} testID="save-email" />
      <If when={contact()}>
        {(saved) => <Text class="text-sm text-muted-foreground">{`Saved: ${saved()}`}</Text>}
      </If>
    </View>
  );
}
