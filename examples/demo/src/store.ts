import { signal } from "nsh";

const contactEmail = signal<string | null>(null);

export const contact = () => contactEmail();

export function setContact(email: string) {
  contactEmail.set(email);
}
