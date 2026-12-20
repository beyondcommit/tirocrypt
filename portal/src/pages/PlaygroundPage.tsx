import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
} from 'react';
import { useQuery } from '@tanstack/react-query';
import {
  Check,
  Copy,
  KeyRound,
  Lock,
  RefreshCw,
  Unlock,
} from 'lucide-react';
import { ApiError, api } from '../api/client';
import type {
  DecryptDataKeyResponse,
  DecryptResponse,
  EncryptResponse,
  GenerateDataKeyResponse,
  KeySpec,
  RewrapResponse,
} from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { getPortalConfig } from '../config/brand';
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Spinner,
} from '../components/ui';

type PlaygroundTab = 'encrypt' | 'decrypt' | 'rewrap' | 'datakey';
type TextEncoding = 'utf8' | 'base64';

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

export function utf8ToBase64(text: string): string {
  const bytes = UTF8_ENCODER.encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToUtf8(b64: string): { text: string; validUtf8: boolean } {
  const binary = atob(b64.trim());
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  try {
    return { text: UTF8_DECODER.decode(bytes), validUtf8: true };
  } catch {
    return { text: b64, validUtf8: false };
  }
}

function normalizeStrictBase64(raw: string, label: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`${label} cannot be empty.`);
  }
  if (trimmed.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(trimmed)) {
    throw new Error(`${label} must be valid standard Base64.`);
  }
  try {
    const binary = atob(trimmed);
    if (btoa(binary) !== trimmed) {
      throw new Error(`${label} has invalid Base64 padding.`);
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('Base64')) throw err;
    throw new Error(`${label} must be valid standard Base64.`);
  }
  return trimmed;
}

function encodeOptionalAad(raw: string, encoding: TextEncoding): string | undefined {
  if (raw.length === 0) return undefined;
  return encoding === 'utf8'
    ? utf8ToBase64(raw)
    : normalizeStrictBase64(raw, 'AAD');
}

function parseOptionalKeyVersion(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (!/^\d+$/.test(trimmed)) {
    throw new Error('Key version must be a positive integer.');
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new Error('Key version must be >= 1.');
  }
  return parsed;
}

function EncodingToggle({
  value,
  onChange,
  label,
}: {
  value: TextEncoding;
  onChange: (next: TextEncoding) => void;
  label: string;
}) {
  return (
    <div
      role="group"
      aria-label={label}
      className="inline-flex rounded-md border border-[var(--tc-border)] bg-[var(--tc-bg)] p-0.5 text-[11px]"
    >
      <button
        type="button"
        onClick={() => onChange('utf8')}
        aria-pressed={value === 'utf8'}
        className={`rounded px-2 py-0.5 font-medium transition-colors cursor-pointer ${
          value === 'utf8'
            ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
            : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
        }`}
      >
        UTF-8
      </button>
      <button
        type="button"
        onClick={() => onChange('base64')}
        aria-pressed={value === 'base64'}
        className={`rounded px-2 py-0.5 font-medium transition-colors cursor-pointer ${
          value === 'base64'
            ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
            : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
        }`}
      >
        Base64
      </button>
    </div>
  );
}

function CopyResultButton({
  value,
  label,
}: {
  value: string;
  label: string;
}) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    try {
      await navigator.clipboard?.writeText(value);
      setCopied(true);
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
      }
      timerRef.current = window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard may be unavailable in restricted contexts.
    }
  };

  return (
    <Button
      variant="secondary"
      size="sm"
      onClick={() => void handleCopy()}
      aria-label={label}
      leftIcon={
        copied ? (
          <Check className="h-3.5 w-3.5 text-[var(--tc-success)]" aria-hidden="true" />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
        )
      }
    >
      {copied ? 'Copied' : 'Copy'}
    </Button>
  );
}

export function PlaygroundPage() {
  const config = getPortalConfig();
  const { namespace } = useAuth();

  const [activeTab, setActiveTab] = useState<PlaygroundTab>('encrypt');
  const [selectedKey, setSelectedKey] = useState('');
  const [customKeyMode, setCustomKeyMode] = useState(false);
  const [customKeyName, setCustomKeyName] = useState('');

  // Encrypt state
  const [encryptPlaintext, setEncryptPlaintext] = useState('');
  const [encryptEncoding, setEncryptEncoding] = useState<TextEncoding>('utf8');
  const [encryptAad, setEncryptAad] = useState('');
  const [encryptAadEncoding, setEncryptAadEncoding] = useState<TextEncoding>('utf8');
  const [encryptLoading, setEncryptLoading] = useState(false);
  const [encryptError, setEncryptError] = useState<string | null>(null);
  const [encryptResult, setEncryptResult] = useState<EncryptResponse | null>(null);

  // Decrypt state
  const [decryptCiphertext, setDecryptCiphertext] = useState('');
  const [decryptAad, setDecryptAad] = useState('');
  const [decryptAadEncoding, setDecryptAadEncoding] = useState<TextEncoding>('utf8');
  const [decryptKeyVersion, setDecryptKeyVersion] = useState('');
  const [decryptOutputEncoding, setDecryptOutputEncoding] =
    useState<TextEncoding>('utf8');
  const [decryptLoading, setDecryptLoading] = useState(false);
  const [decryptError, setDecryptError] = useState<string | null>(null);
  const [decryptResult, setDecryptResult] = useState<DecryptResponse | null>(null);

  // Rewrap state
  const [rewrapCiphertext, setRewrapCiphertext] = useState('');
  const [rewrapAad, setRewrapAad] = useState('');
  const [rewrapAadEncoding, setRewrapAadEncoding] = useState<TextEncoding>('utf8');
  const [rewrapKeyVersion, setRewrapKeyVersion] = useState('');
  const [rewrapLoading, setRewrapLoading] = useState(false);
  const [rewrapError, setRewrapError] = useState<string | null>(null);
  const [rewrapResult, setRewrapResult] = useState<RewrapResponse | null>(null);

  // DataKey Generate state
  const [dkReturnPlaintext, setDkReturnPlaintext] = useState(true);
  const [dkGenerateAad, setDkGenerateAad] = useState('');
  const [dkGenerateAadEncoding, setDkGenerateAadEncoding] =
    useState<TextEncoding>('utf8');
  const [dkGenerateLoading, setDkGenerateLoading] = useState(false);
  const [dkGenerateError, setDkGenerateError] = useState<string | null>(null);
  const [dkGenerateResult, setDkGenerateResult] =
    useState<GenerateDataKeyResponse | null>(null);

  // DataKey Decrypt state
  const [dkWrappedKey, setDkWrappedKey] = useState('');
  const [dkDecryptAad, setDkDecryptAad] = useState('');
  const [dkDecryptAadEncoding, setDkDecryptAadEncoding] =
    useState<TextEncoding>('utf8');
  const [dkDecryptKeyVersion, setDkDecryptKeyVersion] = useState('');
  const [dkDecryptLoading, setDkDecryptLoading] = useState(false);
  const [dkDecryptError, setDkDecryptError] = useState<string | null>(null);
  const [dkDecryptResult, setDkDecryptResult] =
    useState<DecryptDataKeyResponse | null>(null);

  const keySelectId = useId();
  const customKeyInputId = useId();
  const encryptPlaintextId = useId();
  const encryptAadId = useId();
  const decryptCiphertextId = useId();
  const decryptAadId = useId();
  const decryptVersionId = useId();
  const rewrapCiphertextId = useId();
  const rewrapAadId = useId();
  const rewrapVersionId = useId();
  const dkReturnPlaintextId = useId();
  const dkGenAadId = useId();
  const dkWrappedId = useId();
  const dkDecAadId = useId();
  const dkDecVersionId = useId();

  const clearTransientState = useCallback(() => {
    setEncryptPlaintext('');
    setEncryptAad('');
    setEncryptError(null);
    setEncryptResult(null);

    setDecryptCiphertext('');
    setDecryptAad('');
    setDecryptKeyVersion('');
    setDecryptError(null);
    setDecryptResult(null);

    setRewrapCiphertext('');
    setRewrapAad('');
    setRewrapKeyVersion('');
    setRewrapError(null);
    setRewrapResult(null);

    setDkGenerateAad('');
    setDkGenerateError(null);
    setDkGenerateResult(null);

    setDkWrappedKey('');
    setDkDecryptAad('');
    setDkDecryptKeyVersion('');
    setDkDecryptError(null);
    setDkDecryptResult(null);
  }, []);

  // Clear all transient inputs and outputs on unmount.
  useEffect(() => {
    return () => {
      clearTransientState();
    };
  }, [clearTransientState]);

  // Reset key selection and wipe transient buffers on namespace switch.
  useEffect(() => {
    setSelectedKey('');
    setCustomKeyName('');
    setCustomKeyMode(false);
    clearTransientState();
  }, [namespace, clearTransientState]);

  const keysQuery = useQuery({
    queryKey: ['keys', namespace, 'playground'],
    queryFn: () => api.listKeySpecs(namespace, { limit: 100 }),
    retry: false,
  });

  const keysForbidden =
    keysQuery.error instanceof ApiError && keysQuery.error.status === 403;
  const availableKeys: KeySpec[] =
    !keysForbidden && keysQuery.data?.items ? keysQuery.data.items : [];

  useEffect(() => {
    if (
      !keysForbidden &&
      !customKeyMode &&
      availableKeys.length > 0 &&
      !availableKeys.some((k) => k.name === selectedKey)
    ) {
      setSelectedKey(availableKeys[0].name);
    }
  }, [availableKeys, customKeyMode, keysForbidden, selectedKey]);

  const usingTextKeyInput =
    keysForbidden || customKeyMode || (!keysQuery.isLoading && availableKeys.length === 0);
  const activeKeyName = (usingTextKeyInput ? customKeyName : selectedKey).trim();
  const isFf1 = availableKeys.some(k => k.name === activeKeyName && k.algorithm === 'FpeFf1');
  useEffect(() => {
    if (isFf1 && activeTab === 'datakey') setActiveTab('encrypt');
  }, [isFf1, activeTab]);

  const resolveKeyNameOrThrow = (): string => {
    if (!activeKeyName) {
      throw new Error('Select or enter a target key spec name.');
    }
    return activeKeyName;
  };

  const handleEncrypt = async (event: FormEvent) => {
    event.preventDefault();
    setEncryptError(null);
    setEncryptResult(null);

    let keyName: string;
    let plaintextB64: string;
    let aadB64: string | undefined;
    try {
      keyName = resolveKeyNameOrThrow();
      if (!encryptPlaintext) {
        throw new Error('Enter plaintext to encrypt.');
      }
      plaintextB64 =
        encryptEncoding === 'utf8'
          ? utf8ToBase64(encryptPlaintext)
          : normalizeStrictBase64(encryptPlaintext, 'Plaintext');
      aadB64 = encodeOptionalAad(encryptAad, encryptAadEncoding);
    } catch (err) {
      setEncryptError(err instanceof Error ? err.message : 'Invalid input.');
      return;
    }

    setEncryptLoading(true);
    try {
      const resp = await api.encrypt(namespace, keyName, {
        plaintext: plaintextB64,
        ...(aadB64 !== undefined ? { aad: aadB64 } : {}),
      });
      setEncryptResult(resp);
    } catch (err) {
      setEncryptError(
        err instanceof Error ? err.message : 'Encryption request failed.',
      );
    } finally {
      setEncryptLoading(false);
    }
  };

  const handleDecrypt = async (event: FormEvent) => {
    event.preventDefault();
    setDecryptError(null);
    setDecryptResult(null);

    let keyName: string;
    let aadB64: string | undefined;
    let keyVersion: number | undefined;
    const ciphertext = decryptCiphertext.trim();
    try {
      keyName = resolveKeyNameOrThrow();
      if (!ciphertext) {
        throw new Error('Enter a ciphertext to decrypt.');
      }
      aadB64 = encodeOptionalAad(decryptAad, decryptAadEncoding);
      keyVersion = parseOptionalKeyVersion(decryptKeyVersion);
    } catch (err) {
      setDecryptError(err instanceof Error ? err.message : 'Invalid input.');
      return;
    }

    setDecryptLoading(true);
    try {
      const resp = await api.decrypt(namespace, keyName, {
        ciphertext,
        ...(aadB64 !== undefined ? { aad: aadB64 } : {}),
        ...(keyVersion !== undefined ? { key_version: keyVersion } : {}),
      });
      setDecryptResult(resp);
    } catch (err) {
      setDecryptError(
        err instanceof Error ? err.message : 'Decryption request failed.',
      );
    } finally {
      setDecryptLoading(false);
    }
  };

  const handleRewrap = async (event: FormEvent) => {
    event.preventDefault();
    setRewrapError(null);
    setRewrapResult(null);

    let keyName: string;
    let aadB64: string | undefined;
    let keyVersion: number | undefined;
    const ciphertext = rewrapCiphertext.trim();
    try {
      keyName = resolveKeyNameOrThrow();
      if (!ciphertext) {
        throw new Error('Enter a ciphertext to rewrap.');
      }
      aadB64 = encodeOptionalAad(rewrapAad, rewrapAadEncoding);
      keyVersion = parseOptionalKeyVersion(rewrapKeyVersion);
    } catch (err) {
      setRewrapError(err instanceof Error ? err.message : 'Invalid input.');
      return;
    }

    setRewrapLoading(true);
    try {
      const resp = await api.rewrap(namespace, keyName, {
        ciphertext,
        ...(aadB64 !== undefined ? { aad: aadB64 } : {}),
        ...(keyVersion !== undefined ? { key_version: keyVersion } : {}),
      });
      setRewrapResult(resp);
    } catch (err) {
      setRewrapError(
        err instanceof Error ? err.message : 'Rewrap request failed.',
      );
    } finally {
      setRewrapLoading(false);
    }
  };

  const handleGenerateDataKey = async (event: FormEvent) => {
    event.preventDefault();
    setDkGenerateError(null);
    setDkGenerateResult(null);

    let keyName: string;
    let aadB64: string | undefined;
    try {
      keyName = resolveKeyNameOrThrow();
      aadB64 = encodeOptionalAad(dkGenerateAad, dkGenerateAadEncoding);
    } catch (err) {
      setDkGenerateError(err instanceof Error ? err.message : 'Invalid input.');
      return;
    }

    setDkGenerateLoading(true);
    try {
      const resp = await api.generateDataKey(namespace, keyName, {
        key_bits: 256,
        return_plaintext: dkReturnPlaintext,
        ...(aadB64 !== undefined ? { aad: aadB64 } : {}),
      });
      setDkGenerateResult(resp);
    } catch (err) {
      setDkGenerateError(
        err instanceof Error ? err.message : 'Failed to generate data key.',
      );
    } finally {
      setDkGenerateLoading(false);
    }
  };

  const handleDecryptDataKey = async (event: FormEvent) => {
    event.preventDefault();
    setDkDecryptError(null);
    setDkDecryptResult(null);

    let keyName: string;
    let aadB64: string | undefined;
    let keyVersion: number | undefined;
    const wrappedKey = dkWrappedKey.trim();
    try {
      keyName = resolveKeyNameOrThrow();
      if (!wrappedKey) {
        throw new Error('Enter a wrapped data key to decrypt.');
      }
      aadB64 = encodeOptionalAad(dkDecryptAad, dkDecryptAadEncoding);
      keyVersion = parseOptionalKeyVersion(dkDecryptKeyVersion);
    } catch (err) {
      setDkDecryptError(err instanceof Error ? err.message : 'Invalid input.');
      return;
    }

    setDkDecryptLoading(true);
    try {
      const resp = await api.decryptDataKey(namespace, keyName, {
        wrapped_key: wrappedKey,
        ...(aadB64 !== undefined ? { aad: aadB64 } : {}),
        ...(keyVersion !== undefined ? { key_version: keyVersion } : {}),
      });
      setDkDecryptResult(resp);
    } catch (err) {
      setDkDecryptError(
        err instanceof Error ? err.message : 'Failed to decrypt data key.',
      );
    } finally {
      setDkDecryptLoading(false);
    }
  };

  const decodedPlaintext = (() => {
    if (!decryptResult) return null;
    if (decryptOutputEncoding === 'base64') {
      return { display: decryptResult.plaintext, validUtf8: true };
    }
    const decoded = base64ToUtf8(decryptResult.plaintext);
    return { display: decoded.text, validUtf8: decoded.validUtf8 };
  })();

  const ciphertextPlaceholder = isFf1 ? 'Paste the formatted token' : `${config.ciphertextPrefix}1:...`;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-[var(--tc-text)]">
            Crypto Playground
          </h1>
          <p className="mt-1 text-sm text-[var(--tc-text-muted)]">
            Interactive {config.brandName} data-plane evaluation for{' '}
            <code className="rounded bg-[var(--tc-surface-elevated)] px-1.5 py-0.5 font-mono text-xs text-[var(--tc-text)]">
              {namespace}
            </code>
            .
          </p>
        </div>
        <Button variant="ghost" size="sm" onClick={clearTransientState}>
          Clear Buffers
        </Button>
      </div>

      <Alert variant="warning" title="Dev & Staging Evaluation Only">
        Do not paste production secrets, customer PII, or live credentials into the
        Crypto Playground. All inputs and results remain strictly in React memory and
        are cleared when you switch namespaces or leave this page.
      </Alert>

      {/* Target Key Spec Picker */}
      <Card>
        <CardContent className="space-y-3 py-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label
              htmlFor={usingTextKeyInput ? customKeyInputId : keySelectId}
              className="text-xs font-medium text-[var(--tc-text-muted)]"
            >
              Target Key Spec
            </label>
            {!keysForbidden && availableKeys.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setCustomKeyMode((prev) => !prev);
                  if (!customKeyMode && selectedKey) {
                    setCustomKeyName(selectedKey);
                  }
                }}
                className="text-xs font-medium text-[var(--tc-accent)] hover:underline cursor-pointer"
              >
                {customKeyMode ? 'Choose from listed keys' : 'Enter custom key name'}
              </button>
            )}
          </div>

          {keysQuery.isLoading ? (
            <div className="flex items-center gap-2 text-xs text-[var(--tc-text-muted)]">
              <Spinner size="sm" />
              <span>Loading key specs…</span>
            </div>
          ) : usingTextKeyInput ? (
            <div className="space-y-2">
              {keysForbidden && (
                <Alert variant="info">
                  Key listing returned 403 Forbidden (missing <code>KeyRead</code>).
                  Enter a key spec name directly to run data-plane operations.
                </Alert>
              )}
              <input
                id={customKeyInputId}
                type="text"
                value={customKeyName}
                onChange={(e) => setCustomKeyName(e.target.value)}
                placeholder="e.g. payments-key"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
              />
            </div>
          ) : (
            <select
              id={keySelectId}
              value={selectedKey}
              onChange={(e) => setSelectedKey(e.target.value)}
              className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-sm text-[var(--tc-text)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
            >
              {availableKeys.map((ks) => (
                <option key={ks.id} value={ks.name}>
                  {ks.name} ({ks.algorithm} · v{ks.current_version})
                </option>
              ))}
            </select>
          )}
        </CardContent>
      </Card>

      {isFf1 && (
        <p role="note">FF1 preserves format and reveals repeated values. Use 8–64 bytes of AAD as the tweak.
          Save the tweak and key version for decryption. FF1 cannot detect tampering or a wrong tweak.</p>
      )}
      {/* Operation Tabs */}
      <div
        role="tablist"
        aria-label="Crypto operations"
        className="inline-flex flex-wrap rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface)] p-1"
      >
        {(
          [
            { id: 'encrypt', label: 'Encrypt', icon: Lock },
            { id: 'decrypt', label: 'Decrypt', icon: Unlock },
            { id: 'rewrap', label: 'Rewrap', icon: RefreshCw },
            { id: 'datakey', label: 'DataKey', icon: KeyRound },
          ] as const
        ).map((tab) => {
          if (isFf1 && tab.id === 'datakey') return null;
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 text-xs font-medium transition-colors cursor-pointer ${
                active
                  ? 'bg-[var(--tc-accent-muted)] text-[var(--tc-accent)]'
                  : 'text-[var(--tc-text-muted)] hover:text-[var(--tc-text)]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* ENCRYPT TAB */}
      {activeTab === 'encrypt' && (
        <Card>
          <CardHeader>
            <CardTitle>Encrypt Plaintext</CardTitle>
            <CardDescription>
              Encodes UTF-8 or Base64 plaintext and calls{' '}
              <code>POST /v1/namespaces/{namespace}/keys/…/encrypt</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleEncrypt} className="space-y-4">
              {encryptError && <Alert variant="error">{encryptError}</Alert>}

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor={encryptPlaintextId}
                    className="text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Plaintext
                  </label>
                  <EncodingToggle
                    value={encryptEncoding}
                    onChange={setEncryptEncoding}
                    label="Plaintext encoding"
                  />
                </div>
                <textarea
                  id={encryptPlaintextId}
                  rows={4}
                  value={encryptPlaintext}
                  onChange={(e) => setEncryptPlaintext(e.target.value)}
                  placeholder={
                    encryptEncoding === 'utf8'
                      ? 'Enter sample UTF-8 plaintext…'
                      : 'Enter standard Base64 bytes (e.g. aGVsbG8=)…'
                  }
                  spellCheck={false}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-sm text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <label
                    htmlFor={encryptAadId}
                    className="text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    {isFf1 ? 'Tweak (required)' : 'Additional Authenticated Data (AAD, optional)'}
                  </label>
                  <EncodingToggle
                    value={encryptAadEncoding}
                    onChange={setEncryptAadEncoding}
                    label="Encrypt AAD encoding"
                  />
                </div>
                <input
                  id={encryptAadId}
                  type="text"
                  value={encryptAad}
                  onChange={(e) => setEncryptAad(e.target.value)}
                  placeholder={
                    encryptAadEncoding === 'utf8'
                      ? 'Optional context binding string…'
                      : 'Optional Base64 AAD…'
                  }
                  autoComplete="off"
                  spellCheck={false}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
              </div>

              <Button
                type="submit"
                loading={encryptLoading}
                leftIcon={<Lock className="h-4 w-4" aria-hidden="true" />}
              >
                Encrypt
              </Button>
            </form>

            {encryptResult && (
              <div className="space-y-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-[var(--tc-text)]">
                      Ciphertext
                    </span>
                    <Badge variant="info">v{encryptResult.key_version}</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setDecryptCiphertext(encryptResult.ciphertext);
                        setDecryptKeyVersion(String(encryptResult.key_version));
                        setDecryptAad(encryptAad);
                        setDecryptAadEncoding(encryptAadEncoding);
                        setActiveTab('decrypt');
                      }}
                    >
                      Send to Decrypt
                    </Button>
                    <CopyResultButton
                      value={encryptResult.ciphertext}
                      label="Copy ciphertext"
                    />
                  </div>
                </div>
                <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)]">
                  {encryptResult.ciphertext}
                </pre>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* DECRYPT TAB */}
      {activeTab === 'decrypt' && (
        <Card>
          <CardHeader>
            <CardTitle>Decrypt Ciphertext</CardTitle>
            <CardDescription>
              Verifies and decrypts ciphertext via{' '}
              <code>POST /v1/namespaces/{namespace}/keys/…/decrypt</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleDecrypt} className="space-y-4">
              {decryptError && <Alert variant="error">{decryptError}</Alert>}

              <div className="space-y-1.5">
                <label
                  htmlFor={decryptCiphertextId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  Ciphertext
                </label>
                <textarea
                  id={decryptCiphertextId}
                  rows={3}
                  value={decryptCiphertext}
                  onChange={(e) => setDecryptCiphertext(e.target.value)}
                  placeholder={ciphertextPlaceholder}
                  spellCheck={false}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="space-y-1.5 sm:col-span-2">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={decryptAadId}
                      className="text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      {isFf1 ? 'Tweak (required)' : 'AAD (optional)'}
                    </label>
                    <EncodingToggle
                      value={decryptAadEncoding}
                      onChange={setDecryptAadEncoding}
                      label="Decrypt AAD encoding"
                    />
                  </div>
                  <input
                    id={decryptAadId}
                    type="text"
                    value={decryptAad}
                    onChange={(e) => setDecryptAad(e.target.value)}
                    placeholder={
                      decryptAadEncoding === 'utf8'
                        ? 'Must match encryption AAD…'
                        : 'Base64 AAD…'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={decryptVersionId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    {isFf1 ? 'Source key version (required)' : 'Key Version (optional)'}
                  </label>
                  <input
                    id={decryptVersionId}
                    type="number"
                    min={1}
                    value={decryptKeyVersion}
                    onChange={(e) => setDecryptKeyVersion(e.target.value)}
                    placeholder="Auto"
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>
              </div>

              <Button
                type="submit"
                loading={decryptLoading}
                leftIcon={<Unlock className="h-4 w-4" aria-hidden="true" />}
              >
                Decrypt
              </Button>
            </form>

            {decryptResult && decodedPlaintext && (
              <div className="space-y-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-[var(--tc-text)]">
                      Decrypted Plaintext
                    </span>
                    <Badge variant="info">v{decryptResult.key_version}</Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <EncodingToggle
                      value={decryptOutputEncoding}
                      onChange={setDecryptOutputEncoding}
                      label="Decrypted plaintext view"
                    />
                    <CopyResultButton
                      value={decodedPlaintext.display}
                      label="Copy decrypted plaintext"
                    />
                  </div>
                </div>
                {!decodedPlaintext.validUtf8 && decryptOutputEncoding === 'utf8' && (
                  <p className="text-xs text-[var(--tc-warning)]">
                    Payload contains non-UTF-8 bytes; displaying raw Base64.
                  </p>
                )}
                <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)]">
                  {decodedPlaintext.display}
                </pre>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* REWRAP TAB */}
      {activeTab === 'rewrap' && (
        <Card>
          <CardHeader>
            <CardTitle>Rewrap Ciphertext</CardTitle>
            <CardDescription>
              Re-encrypts an existing ciphertext under the current or specified key
              version without exposing plaintext to the caller.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form onSubmit={handleRewrap} className="space-y-4">
              {rewrapError && <Alert variant="error">{rewrapError}</Alert>}

              <div className="space-y-1.5">
                <label
                  htmlFor={rewrapCiphertextId}
                  className="block text-xs font-medium text-[var(--tc-text-muted)]"
                >
                  Source Ciphertext
                </label>
                <textarea
                  id={rewrapCiphertextId}
                  rows={3}
                  value={rewrapCiphertext}
                  onChange={(e) => setRewrapCiphertext(e.target.value)}
                  placeholder={ciphertextPlaceholder}
                  spellCheck={false}
                  className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                />
              </div>

              <div className="grid gap-4 sm:grid-cols-3">
                <div className="space-y-1.5 sm:col-span-2">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={rewrapAadId}
                      className="text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      {isFf1 ? 'Tweak (required)' : 'AAD (optional)'}
                    </label>
                    <EncodingToggle
                      value={rewrapAadEncoding}
                      onChange={setRewrapAadEncoding}
                      label="Rewrap AAD encoding"
                    />
                  </div>
                  <input
                    id={rewrapAadId}
                    type="text"
                    value={rewrapAad}
                    onChange={(e) => setRewrapAad(e.target.value)}
                    placeholder={
                      rewrapAadEncoding === 'utf8'
                        ? 'Must match original AAD…'
                        : 'Base64 AAD…'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="space-y-1.5">
                  <label
                    htmlFor={rewrapVersionId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    {isFf1 ? 'Source key version (required)' : 'Target Key Version (optional)'}
                  </label>
                  <input
                    id={rewrapVersionId}
                    type="number"
                    min={1}
                    value={rewrapKeyVersion}
                    onChange={(e) => setRewrapKeyVersion(e.target.value)}
                    placeholder="Latest"
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>
              </div>

              <Button
                type="submit"
                loading={rewrapLoading}
                leftIcon={<RefreshCw className="h-4 w-4" aria-hidden="true" />}
              >
                Rewrap
              </Button>
            </form>

            {rewrapResult && (
              <div className="space-y-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-[var(--tc-text)]">
                      Rewrapped Ciphertext
                    </span>
                    <Badge variant="info">v{rewrapResult.key_version}</Badge>
                  </div>
                  <CopyResultButton
                    value={rewrapResult.ciphertext}
                    label="Copy rewrapped ciphertext"
                  />
                </div>
                <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)]">
                  {rewrapResult.ciphertext}
                </pre>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* DATAKEY TAB */}
      {activeTab === 'datakey' && (
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Generate Data Key */}
          <Card>
            <CardHeader>
              <CardTitle>Generate Data Key</CardTitle>
              <CardDescription>
                Generates a 256-bit DEK wrapped by the selected key spec via{' '}
                <code>POST …/datakey</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form onSubmit={handleGenerateDataKey} className="space-y-4">
                {dkGenerateError && (
                  <Alert variant="error">{dkGenerateError}</Alert>
                )}

                <label
                  htmlFor={dkReturnPlaintextId}
                  className="flex cursor-pointer items-center gap-2.5 text-xs font-medium text-[var(--tc-text)]"
                >
                  <input
                    id={dkReturnPlaintextId}
                    type="checkbox"
                    checked={dkReturnPlaintext}
                    onChange={(e) => setDkReturnPlaintext(e.target.checked)}
                    className="h-4 w-4 rounded accent-[var(--tc-accent)]"
                  />
                  <span>
                    Return plaintext data key (<code>return_plaintext</code>)
                  </span>
                </label>

                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor={dkGenAadId}
                      className="text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      AAD (optional)
                    </label>
                    <EncodingToggle
                      value={dkGenerateAadEncoding}
                      onChange={setDkGenerateAadEncoding}
                      label="Generate DataKey AAD encoding"
                    />
                  </div>
                  <input
                    id={dkGenAadId}
                    type="text"
                    value={dkGenerateAad}
                    onChange={(e) => setDkGenerateAad(e.target.value)}
                    placeholder={
                      dkGenerateAadEncoding === 'utf8'
                        ? 'Optional context binding…'
                        : 'Optional Base64 AAD…'
                    }
                    autoComplete="off"
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <Button
                  type="submit"
                  loading={dkGenerateLoading}
                  leftIcon={<KeyRound className="h-4 w-4" aria-hidden="true" />}
                >
                  Generate Data Key
                </Button>
              </form>

              {dkGenerateResult && (
                <div className="space-y-3 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--tc-text)]">
                        Wrapped Key
                      </span>
                      <Badge variant="info">v{dkGenerateResult.key_version}</Badge>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setDkWrappedKey(dkGenerateResult.wrapped_key);
                          setDkDecryptAad(dkGenerateAad);
                          setDkDecryptAadEncoding(dkGenerateAadEncoding);
                        }}
                      >
                        Use in Decrypt
                      </Button>
                      <CopyResultButton
                        value={dkGenerateResult.wrapped_key}
                        label="Copy wrapped key"
                      />
                    </div>
                  </div>
                  <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-2.5 font-mono text-xs text-[var(--tc-text)]">
                    {dkGenerateResult.wrapped_key}
                  </pre>

                  {dkGenerateResult.plaintext_key !== null ? (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[var(--tc-text)]">
                          Plaintext Key (Base64)
                        </span>
                        <CopyResultButton
                          value={dkGenerateResult.plaintext_key}
                          label="Copy generated plaintext key"
                        />
                      </div>
                      <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-2.5 font-mono text-xs text-[var(--tc-text)]">
                        {dkGenerateResult.plaintext_key}
                      </pre>
                    </div>
                  ) : (
                    <p className="text-xs text-[var(--tc-text-muted)]">
                      Plaintext key omitted (<code>return_plaintext=false</code>).
                    </p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Decrypt Data Key */}
          <Card>
            <CardHeader>
              <CardTitle>Decrypt Data Key</CardTitle>
              <CardDescription>
                Unwraps a wrapped DEK via <code>POST …/datakey/decrypt</code>.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <form onSubmit={handleDecryptDataKey} className="space-y-4">
                {dkDecryptError && (
                  <Alert variant="error">{dkDecryptError}</Alert>
                )}

                <div className="space-y-1.5">
                  <label
                    htmlFor={dkWrappedId}
                    className="block text-xs font-medium text-[var(--tc-text-muted)]"
                  >
                    Wrapped Key
                  </label>
                  <textarea
                    id={dkWrappedId}
                    rows={3}
                    value={dkWrappedKey}
                    onChange={(e) => setDkWrappedKey(e.target.value)}
                    placeholder={ciphertextPlaceholder}
                    spellCheck={false}
                    className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] p-3 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                  />
                </div>

                <div className="grid gap-4 sm:grid-cols-3">
                  <div className="space-y-1.5 sm:col-span-2">
                    <div className="flex items-center justify-between gap-2">
                      <label
                        htmlFor={dkDecAadId}
                        className="text-xs font-medium text-[var(--tc-text-muted)]"
                      >
                        AAD (optional)
                      </label>
                      <EncodingToggle
                        value={dkDecryptAadEncoding}
                        onChange={setDkDecryptAadEncoding}
                        label="Decrypt DataKey AAD encoding"
                      />
                    </div>
                    <input
                      id={dkDecAadId}
                      type="text"
                      value={dkDecryptAad}
                      onChange={(e) => setDkDecryptAad(e.target.value)}
                      placeholder={
                        dkDecryptAadEncoding === 'utf8'
                          ? 'Must match generate AAD…'
                          : 'Base64 AAD…'
                      }
                      autoComplete="off"
                      spellCheck={false}
                      className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor={dkDecVersionId}
                      className="block text-xs font-medium text-[var(--tc-text-muted)]"
                    >
                      Key Version (optional)
                    </label>
                    <input
                      id={dkDecVersionId}
                      type="number"
                      min={1}
                      value={dkDecryptKeyVersion}
                      onChange={(e) => setDkDecryptKeyVersion(e.target.value)}
                      placeholder="Auto"
                      className="w-full rounded-lg border border-[var(--tc-border-strong)] bg-[var(--tc-bg)] px-3 py-2 font-mono text-xs text-[var(--tc-text)] placeholder:text-[var(--tc-text-subtle)] focus:border-[var(--tc-accent)] focus:outline-none focus:ring-2 focus:ring-[var(--tc-accent)]/30"
                    />
                  </div>
                </div>

                <Button
                  type="submit"
                  loading={dkDecryptLoading}
                  leftIcon={<Unlock className="h-4 w-4" aria-hidden="true" />}
                >
                  Decrypt Data Key
                </Button>
              </form>

              {dkDecryptResult && (
                <div className="space-y-2 rounded-lg border border-[var(--tc-border)] bg-[var(--tc-surface-elevated)]/60 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[var(--tc-text)]">
                        Unwrapped Plaintext Key (Base64)
                      </span>
                      <Badge variant="info">v{dkDecryptResult.key_version}</Badge>
                    </div>
                    <CopyResultButton
                      value={dkDecryptResult.plaintext_key}
                      label="Copy decrypted plaintext key"
                    />
                  </div>
                  <pre className="overflow-x-auto break-all whitespace-pre-wrap rounded border border-[var(--tc-border)] bg-[var(--tc-bg)] p-2.5 font-mono text-xs text-[var(--tc-text)]">
                    {dkDecryptResult.plaintext_key}
                  </pre>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {keysQuery.isError && !keysForbidden && (
        <Alert variant="warning">
          Unable to load key specs automatically:{' '}
          {keysQuery.error instanceof Error
            ? keysQuery.error.message
            : 'Unknown error'}
          . You can still type a key spec name above.
        </Alert>
      )}
    </div>
  );
}
