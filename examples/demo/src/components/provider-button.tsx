import { providerById, type ProviderId } from "../providers";
import { ProviderMark } from "./provider-mark";
import { Button } from "../ui/button";

export function ProviderButton(props: { provider: ProviderId; disabled?: boolean; onPress: () => void }) {
  const meta = () => providerById(props.provider);
  return (
    <Button
      label={meta().label}
      icon={<ProviderMark provider={props.provider} />}
      disabled={props.disabled}
      onPress={props.onPress}
      class={meta().buttonClass}
      labelClass={meta().labelClass}
      testID={`provider-${props.provider}`}
    />
  );
}
