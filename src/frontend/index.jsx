import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  CodeBlock,
  Heading,
  Inline,
  Label,
  Link,
  Lozenge,
  SectionMessage,
  Stack,
  Text,
  TextArea,
  Textfield,
} from "@forge/react";
import { invoke } from "@forge/bridge";

function fileUrl(file) {
  return `data:${file.mediaType};charset=utf-8,${encodeURIComponent(file.content)}`;
}

function licenseBadgeLabel(license) {
  if (!license) return "LICENSE: CHECKING";
  if (license.reason === "ACTIVE_LICENSE") return "LICENSE: ACTIVE";
  if (license.reason === "NON_PRODUCTION_BYPASS") return `LICENSE: BYPASS (${license.environment.toUpperCase()})`;
  return "LICENSE: REQUIRED";
}

const App = () => {
  const [issueKey, setIssueKey] = useState("SEC-101");
  const [summary, setSummary] = useState("");
  const [description, setDescription] = useState("");
  const [auditState, setAuditState] = useState(null);
  const [scanResult, setScanResult] = useState(null);
  const [exported, setExported] = useState(null);
  const [error, setError] = useState(null);

  const refreshState = async () => {
    try {
      const next = await invoke("getAuditState");
      setAuditState(next);
    } catch (cause) {
      setError(cause.message);
    }
  };

  useEffect(() => {
    refreshState();
  }, []);

  const scan = async () => {
    setError(null);
    try {
      const result = await invoke("scanIssue", { issueKey, summary, description });
      setScanResult(result);
      await refreshState();
    } catch (cause) {
      setError(cause.message);
    }
  };

  const verifyChain = async () => {
    setError(null);
    try {
      const chain = await invoke("verifyAuditChain");
      setAuditState((prev) => ({ ...(prev || {}), chain }));
    } catch (cause) {
      setError(cause.message);
    }
  };

  const exportBundle = async () => {
    setError(null);
    try {
      const result = await invoke("exportComplianceBundle");
      setExported(result);
    } catch (cause) {
      setError(cause.message);
    }
  };

  const chain = scanResult?.chain || auditState?.chain || null;
  const license = auditState?.license || null;
  const entryCount = chain?.entryCount ?? auditState?.entries?.length ?? 0;

  return (
    <Box padding="space.300">
      <Stack space="space.250">
        <Inline spread="space-between" alignBlock="center">
          <Stack space="space.050">
            <Heading size="large">ForgeGuard Compliance Console</Heading>
            <Text>16 deterministic rules · Forge Compute · Runs on Atlassian (zero external egress)</Text>
          </Stack>
          <Inline space="space.100" alignBlock="center">
            <Lozenge appearance={license?.allowed ? "success" : "removed"}>
              {licenseBadgeLabel(license)}
            </Lozenge>
            <Lozenge appearance={chain?.verified === false ? "removed" : "success"}>
              {chain ? (chain.verified ? "SHA-256 CHAIN: VERIFIED" : "SHA-256 CHAIN: TAMPERED") : "SHA-256 CHAIN: READY"}
            </Lozenge>
            <Badge appearance="primary">{entryCount}</Badge>
          </Inline>
        </Inline>

        {error && (
          <SectionMessage appearance="error" title="Action failed">
            <Text>{error}</Text>
          </SectionMessage>
        )}

        <Stack space="space.150">
          <Box>
            <Label labelFor="issue-key">Jira issue key</Label>
            <Textfield id="issue-key" value={issueKey} onChange={(e) => setIssueKey(e.target.value)} />
          </Box>
          <Box>
            <Label labelFor="issue-summary">Issue summary</Label>
            <Textfield id="issue-summary" value={summary} onChange={(e) => setSummary(e.target.value)} />
          </Box>
          <Box>
            <Label labelFor="issue-description">Issue description</Label>
            <TextArea id="issue-description" value={description} onChange={(e) => setDescription(e.target.value)} />
          </Box>
          <Inline space="space.150">
            <Button appearance="primary" onClick={scan}>Scan issue</Button>
            <Button appearance="default" onClick={verifyChain}>Verify SHA-256 chain</Button>
            <Button appearance="primary" isDisabled={license ? !license.allowed : false} onClick={exportBundle}>
              Export Compliance Bundle
            </Button>
          </Inline>
        </Stack>

        {scanResult && (
          <Stack space="space.100">
            <Heading size="medium">Policy: {scanResult.policyDecision}</Heading>
            <Text>Risk score: {scanResult.riskScore} · Rules evaluated: {scanResult.scannedRuleCount}</Text>
            {scanResult.violations.map((violation) => (
              <Text key={violation.ruleId}>
                {violation.ruleId} · {violation.severity} · {violation.description}
              </Text>
            ))}
          </Stack>
        )}

        {chain && (
          <Box>
            <Text>SHA-256 chain head ({entryCount} entries):</Text>
            <CodeBlock language="text" text={chain.chainHeadHash} />
          </Box>
        )}

        {exported && (
          <Stack space="space.150">
            <SectionMessage appearance="information" title="Compliance bundle ready">
              <Text>Exported {exported.entryCount} entries. Chain verified: {String(exported.verified)}</Text>
              <CodeBlock language="text" text={exported.chainHeadHash} />
            </SectionMessage>
            <Inline space="space.150">
              <Link href={fileUrl(exported.json)} openNewTab>Download signed JSON</Link>
              <Link href={fileUrl(exported.csv)} openNewTab>Download CSV</Link>
            </Inline>
          </Stack>
        )}
      </Stack>
    </Box>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
