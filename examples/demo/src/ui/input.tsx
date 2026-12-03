import { Input as BaseInput, type InputProps } from "nsh/base";

type FieldProps = Pick<
  InputProps,
  | "value"
  | "onChange"
  | "onSubmit"
  | "onBlur"
  | "ref"
  | "placeholder"
  | "masked"
  | "keyboardType"
  | "autoCapitalize"
  | "autoCorrect"
  | "autoComplete"
  | "returnKeyType"
  | "submitBehavior"
  | "testID"
>;

export function Input(props: FieldProps & { class?: string; invalid?: boolean }) {
  return (
    <BaseInput
      value={props.value}
      onChange={props.onChange}
      onSubmit={props.onSubmit}
      onBlur={props.onBlur}
      ref={props.ref}
      placeholder={props.placeholder}
      masked={props.masked}
      keyboardType={props.keyboardType}
      autoCapitalize={props.autoCapitalize}
      autoCorrect={props.autoCorrect}
      autoComplete={props.autoComplete}
      returnKeyType={props.returnKeyType}
      submitBehavior={props.submitBehavior}
      testID={props.testID}
      class={`min-h-11 rounded-(--radius) border bg-background px-3 py-2 text-base text-foreground ${
        props.invalid ? "border-destructive focus:border-destructive" : "border-input focus:border-ring"
      } ${props.class ?? ""}`}
    />
  );
}
