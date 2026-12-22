import { useEffect, useRef, useState } from "react";
import { useTooltip } from "./Tooltip";

export const DEFAULT_TRUNCATE_LIMIT = 64;

type Segmenter = {
  segment(input: string): Iterable<{ segment: string }>;
};

let cachedSegmenter: Segmenter | null | undefined;

const graphemeSegmenter = (): Segmenter | null => {
  if (cachedSegmenter !== undefined) return cachedSegmenter;
  const intl = Intl as unknown as { Segmenter?: new (locale?: string, options?: { granularity: string }) => Segmenter };
  if (typeof intl.Segmenter !== "function") {
    cachedSegmenter = null;
    return cachedSegmenter;
  }
  try {
    cachedSegmenter = new intl.Segmenter(undefined, { granularity: "grapheme" });
  } catch {
    cachedSegmenter = null;
  }
  return cachedSegmenter;
};

/** Truncate text to a grapheme-aware character limit with a single ellipsis. */
export const truncateText = (text: string, maxChars: number = DEFAULT_TRUNCATE_LIMIT): string => {
  if (maxChars <= 0 || text.length <= maxChars) return text;
  const segmenter = graphemeSegmenter();
  const units = segmenter ? Array.from(segmenter.segment(text), (part) => part.segment) : Array.from(text);
  if (units.length <= maxChars) return text;
  return `${units.slice(0, maxChars).join("")}…`;
};

export interface TruncatedTextProps {
  /** Full text to show; never mutate or omit content for the tooltip. */
  text: string;
  /** Character limit before adding an ellipsis; CSS ellipsis still applies when space is narrower. */
  maxChars?: number;
  className?: string;
  dir?: "ltr" | "rtl" | "auto";
  /** Whether truncated text takes keyboard focus to reveal the tooltip. Use false inside buttons. */
  focusable?: boolean;
}

export const TruncatedText = ({
  text,
  maxChars = DEFAULT_TRUNCATE_LIMIT,
  className,
  dir,
  focusable = true,
}: TruncatedTextProps) => {
  const triggerRef = useRef<HTMLSpanElement>(null);
  const displayText = truncateText(text, maxChars);
  const truncatedByChars = displayText !== text;
  const [overflowing, setOverflowing] = useState(false);
  const truncated = truncatedByChars || overflowing;
  const { triggerProps, tooltip } = useTooltip(triggerRef, text, truncated);

  useEffect(() => {
    if (truncatedByChars) {
      setOverflowing(false);
      return;
    }
    const element = triggerRef.current;
    if (!element) return;
    const measure = () => {
      setOverflowing(element.scrollWidth > element.clientWidth + 1);
    };
    measure();
    const observer =
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    observer?.observe(element);
    window.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [displayText, truncatedByChars, className]);

  const classes = className ? `truncated-text ${className}` : "truncated-text";
  return (
    <>
      <span
        ref={triggerRef}
        className={classes}
        dir={dir}
        data-truncated={truncated ? "true" : undefined}
        tabIndex={truncated && focusable ? 0 : undefined}
        {...triggerProps}
      >
        {truncatedByChars ? (
          <>
            <span aria-hidden="true">{displayText}</span>
            <span className="ui-visually-hidden">{text}</span>
          </>
        ) : (
          text
        )}
      </span>
      {tooltip}
    </>
  );
};
