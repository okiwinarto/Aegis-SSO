"use client";

import { useRef, type ClipboardEvent, type KeyboardEvent } from "react";

interface TotpCodeInputProps {
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
  autoFocus?: boolean;
  idPrefix?: string;
}

export function TotpCodeInput({
  value,
  onChange,
  disabled = false,
  autoFocus = true,
  idPrefix = "totp-digit",
}: TotpCodeInputProps) {
  const refs = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] ?? "");

  function focusIndex(idx: number) {
    const clamped = Math.max(0, Math.min(5, idx));
    refs.current[clamped]?.focus();
    refs.current[clamped]?.select();
  }

  function handleChange(idx: number, raw: string) {
    const numeric = raw.replace(/\D/g, "");
    if (!numeric) {
      const nextDigits = [...digits];
      nextDigits[idx] = "";
      onChange(nextDigits.join(""));
      return;
    }

    const nextDigits = [...digits];
    if (numeric.length > 1) {
      for (let i = 0; i < numeric.length && idx + i < 6; i++) {
        nextDigits[idx + i] = numeric[i] ?? "";
      }
      onChange(nextDigits.join(""));
      focusIndex(Math.min(5, idx + numeric.length));
      return;
    }

    nextDigits[idx] = numeric;
    onChange(nextDigits.join(""));
    if (idx < 5) {
      focusIndex(idx + 1);
    }
  }

  function handleKeyDown(idx: number, event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "Backspace") {
      if (!digits[idx] && idx > 0) {
        event.preventDefault();
        const nextDigits = [...digits];
        nextDigits[idx - 1] = "";
        onChange(nextDigits.join(""));
        focusIndex(idx - 1);
      }
    } else if (event.key === "ArrowLeft" && idx > 0) {
      event.preventDefault();
      focusIndex(idx - 1);
    } else if (event.key === "ArrowRight" && idx < 5) {
      event.preventDefault();
      focusIndex(idx + 1);
    }
  }

  function handlePaste(event: ClipboardEvent<HTMLInputElement>) {
    const pasted = event.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
    if (!pasted) {
      return;
    }
    event.preventDefault();
    onChange(pasted);
    focusIndex(Math.min(5, pasted.length - 1));
  }

  return (
    <div
      className="flex items-center justify-between gap-2 sm:gap-2.5"
      role="group"
      aria-label="Kode verifikasi 6 digit"
    >
      {digits.map((digit, idx) => (
        <input
          key={idx}
          ref={(el) => {
            refs.current[idx] = el;
          }}
          id={`${idPrefix}-${idx}`}
          type="text"
          inputMode="numeric"
          autoComplete={idx === 0 ? "one-time-code" : "off"}
          pattern="[0-9]*"
          maxLength={6}
          value={digit}
          disabled={disabled}
          autoFocus={autoFocus && idx === 0}
          aria-label={`Digit ke-${idx + 1}`}
          onChange={(e) => handleChange(idx, e.target.value)}
          onKeyDown={(e) => handleKeyDown(idx, e)}
          onPaste={handlePaste}
          onFocus={(e) => e.currentTarget.select()}
          className="h-12 w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] text-center font-mono text-xl font-semibold text-[var(--ink)] transition-colors hover:border-[var(--border-strong)] focus:border-[var(--accent)] focus:shadow-[0_0_0_3px_var(--accent-soft)] focus:outline-none disabled:opacity-55 sm:h-13"
        />
      ))}
    </div>
  );
}
