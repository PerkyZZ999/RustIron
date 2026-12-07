// Item 181: the commands the Console shows carry what this server's observation knows.
import { fillKnownFacts } from "./cli-commands";
import { useData } from "./data";

export function useFillKnown(): (text: string) => string {
  const { source } = useData();
  const host = source.kind === "live" ? source.host : null;
  const facts = host
    ? {
        hostEpoch: host.host_epoch,
        issuer: host.issuer,
        signerPolicyEpoch: host.signer_policy_epoch,
        destinationId: host.backup_destination,
      }
    : {};
  return (text) => fillKnownFacts(text, facts);
}
