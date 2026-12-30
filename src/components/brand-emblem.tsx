export interface BrandEmblemProps {
  size?: "sm" | "md";
}

/**
 * Aegis — Tameng Pelindung emblem.
 * Architectural double-bevel shield with an amber protective keystone.
 */
export function BrandEmblem({ size = "md" }: BrandEmblemProps) {
  const isSmall = size === "sm";
  const boxClass = isSmall
    ? "inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)]"
    : "inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)]";
  const svgSize = isSmall ? 18 : 22;

  return (
    <span className={boxClass}>
      <svg
        width={svgSize}
        height={svgSize}
        viewBox="0 0 24 24"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-hidden="true"
      >
        <path
          d="M12 2.4L4.4 5.45V11.35C4.4 16.25 7.62 20.38 12 21.75C16.38 20.38 19.6 16.25 19.6 11.35V5.45L12 2.4Z"
          stroke="var(--accent)"
          strokeWidth="1.75"
          strokeLinejoin="round"
        />
        <path
          d="M12 5.2L7.1 7.15V11.25C7.1 14.55 9.15 17.45 12 18.55C14.85 17.45 16.9 14.55 16.9 11.25V7.15L12 5.2Z"
          fill="var(--accent)"
          fillOpacity="0.12"
          stroke="var(--accent)"
          strokeOpacity="0.45"
          strokeWidth="1"
          strokeLinejoin="round"
        />
        <path
          d="M12 8.2L9.4 13.7H11.15L12 11.75L12.85 13.7H14.6L12 8.2Z"
          fill="var(--accent)"
        />
        <circle cx="12" cy="15.3" r="1.25" fill="var(--amber)" />
      </svg>
    </span>
  );
}
