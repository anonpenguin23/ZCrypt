/**
 * The SDK end to end on a phone: open an account, sync from a node, show the balance, plan a
 * transfer, approve it, prove and broadcast it. Stores are kept in memory here; a real app keeps
 * them encrypted (see the README, "Storing the coin store").
 */
import { useRef, useState } from "react";
import { Button, SafeAreaView, ScrollView, StyleSheet, Text, TextInput, View } from "react-native";
import {
  describeAddress,
  isSupported,
  isZcryptError,
  openWallet,
  type StoreStorage,
  type StoreSummary,
  type TransferPlan,
  type ZcryptWallet,
} from "react-native-zcrypt";

const memory = new Map<string, Uint8Array>();
const storage: StoreStorage = {
  // One store per account and chain generation: the wallet refuses a store of another account.
  load: async (chainTag, account) => memory.get(`${account}|${chainTag}`) ?? null,
  save: async (chainTag, account, bytes) => void memory.set(`${account}|${chainTag}`, bytes),
};

function describe(err: unknown): string {
  return isZcryptError(err) ? `${err.kind}: ${err.message}` : String(err);
}

export default function App() {
  const [nodeUrl, setNodeUrl] = useState("https://rpc.zcrypt.network");
  const [phrase, setPhrase] = useState("");
  const [address, setAddress] = useState<string | null>(null);
  const [summary, setSummary] = useState<StoreSummary | null>(null);
  const [status, setStatus] = useState(isSupported() ? "" : "This device cannot run ZCrypt (32-bit).");
  const [to, setTo] = useState("");
  const [amount, setAmount] = useState("");
  const [plan, setPlan] = useState<TransferPlan | null>(null);
  const wallet = useRef<ZcryptWallet | null>(null);

  const run = (label: string, step: () => Promise<void>) => async () => {
    setStatus(label);
    try {
      await step();
    } catch (err) {
      setStatus(describe(err));
    }
  };

  const open = run("Opening…", async () => {
    await wallet.current?.close();
    // A restored phrase scans from genesis; a wallet created now would pass birthHeight: "tip".
    wallet.current = await openWallet(
      { mnemonic: phrase },
      { node: { url: nodeUrl, allowInsecureHttp: __DEV__ }, storage },
    );
    setAddress(await wallet.current.address());
    setStatus("Opened. Sync to read the balance.");
  });

  const sync = run("Syncing…", async () => {
    const result = await wallet.current!.sync({
      onProgress: ({ scannedTo, target }) => setStatus(`Block ${scannedTo} of ${target}`),
    });
    setSummary(result.summary);
    setStatus(`Synced to ${result.summary.scanHeight}; ${result.received.length} new coins.`);
  });

  const review = run("Planning…", async () => {
    const recipient = await describeAddress(to);
    setPlan(await wallet.current!.planTransfer(recipient.address, amount));
    setStatus("Check the fingerprint with the recipient, then approve.");
  });

  const send = run("Sending…", async () => {
    const accepted = await wallet.current!.send({ onPhase: (phase) => setStatus(`Send: ${phase}…`) });
    setPlan(null);
    setSummary(await wallet.current!.summary());
    setStatus(`Accepted in block ${accepted.height} (${accepted.hash.slice(0, 12)}…)`);
  });

  return (
    <SafeAreaView style={styles.screen}>
      <ScrollView contentContainerStyle={styles.content}>
        <Text style={styles.title}>ZCrypt SDK example</Text>
        <Text style={styles.warning}>Unaudited cryptography. Use test amounts only.</Text>
        <TextInput style={styles.input} value={nodeUrl} onChangeText={setNodeUrl} autoCapitalize="none" placeholder="Node URL" />
        <TextInput
          style={styles.input}
          value={phrase}
          onChangeText={setPhrase}
          autoCapitalize="none"
          secureTextEntry
          placeholder="Recovery phrase (12 to 24 words)"
        />
        <Button title="Open" onPress={open} />
        {address && (
          <View style={styles.block}>
            <Text selectable numberOfLines={2}>
              {address}
            </Text>
            <Button title="Sync" onPress={sync} />
            {summary && <Text style={styles.balance}>{summary.spendable} ZCRYPT</Text>}
            <TextInput style={styles.input} value={to} onChangeText={setTo} autoCapitalize="none" placeholder="To (zc1…)" />
            <TextInput style={styles.input} value={amount} onChangeText={setAmount} keyboardType="decimal-pad" placeholder="Amount" />
            <Button title="Review" onPress={review} />
          </View>
        )}
        {plan && (
          <View style={styles.block}>
            <Text>
              {plan.amount} ZCRYPT to {plan.to.short} ({plan.to.fingerprint}), fee {plan.fee}, change {plan.change}
            </Text>
            <Button title="Approve and send" onPress={send} />
          </View>
        )}
        <Text style={styles.status}>{status}</Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1 },
  content: { padding: 16, gap: 12 },
  title: { fontSize: 22, fontWeight: "600" },
  warning: { color: "#b45309" },
  input: { borderWidth: StyleSheet.hairlineWidth, borderRadius: 6, padding: 10 },
  block: { gap: 8 },
  balance: { fontSize: 28, fontWeight: "600" },
  status: { opacity: 0.7 },
});
