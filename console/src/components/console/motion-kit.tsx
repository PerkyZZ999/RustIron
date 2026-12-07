/**
 * v0.3 motion kit (roadmap item 56, docs/CONSOLE-SIMPLIFICATION.md#motion).
 *
 * Every motion explains arrival, change, or feedback. It all stops when the
 * operating system asks for reduced motion or the Console preference
 * `data-motion="reduce"` is set on <html>.
 */
import NumberFlow, { type Format } from "@number-flow/react";
import {
  type ComponentType,
  type ReactNode,
  type RefAttributes,
  useEffect,
  useRef,
  useState,
} from "react";

import { type MeterTone, usageTone, useCalmMotion } from "@/components/console/calm-motion";
import { Link } from "@/components/console/link";
import type { Tone } from "@/components/console/simple";
import { Meter, MeterIndicator, MeterTrack } from "@/components/ui/meter";
import { cn } from "@/lib/utils";

/**
 * W897 (item 133): the value to draw. It starts at 0 and moves to `value` on the
 * next frame, so the change animates; under calm motion it starts at `value`.
 */
function useShownValue(value: number): { calm: boolean; shown: number } {
  const calm = useCalmMotion();
  const [shown, setShown] = useState(calm ? value : 0);
  useEffect(() => {
    const frame = requestAnimationFrame(() => setShown(value));
    return () => cancelAnimationFrame(frame);
  }, [value]);
  return { calm, shown };
}

/** A number that counts to its value on arrival and on every change. */
export function AnimatedNumber({
  value,
  format,
  suffix,
  className,
}: {
  value: number;
  format?: Format;
  suffix?: string;
  className?: string;
}) {
  const { calm, shown } = useShownValue(value);
  // The animated digits live in a shadow root that screen readers may skip.
  const text = `${new Intl.NumberFormat("en-US", format).format(value)}${suffix ?? ""}`;
  return (
    <>
      <span aria-hidden="true">
        <NumberFlow
          value={shown}
          format={format}
          suffix={suffix}
          animated={!calm}
          className={cn("tabular-nums", className)}
        />
      </span>
      <span className="sr-only">{text}</span>
    </>
  );
}

const toneClass: Record<MeterTone, string> = {
  ok: "bg-success",
  warn: "bg-warning",
  err: "bg-destructive",
  info: "bg-primary",
};

const wordToneText: Record<Tone, string> = {
  ok: "text-success",
  warn: "text-warning",
  err: "text-destructive",
  unknown: "text-muted-foreground",
};

/**
 * A Coss `Meter` that fills from zero on arrival and glides to new values
 * (the indicator's width transition does the motion).
 */
export function FillMeter({
  value,
  label,
  tone = usageTone(value),
  className,
}: {
  value: number;
  label: string;
  tone?: MeterTone;
  className?: string;
}) {
  const { shown } = useShownValue(value);
  return (
    <Meter value={shown} aria-label={label} className={className}>
      <MeterTrack className="h-1.5 rounded-full">
        <MeterIndicator
          className={cn(
            "rounded-full duration-700 ease-[cubic-bezier(0.16,1,0.3,1)] motion-reduce:transition-none",
            toneClass[tone],
          )}
        />
      </MeterTrack>
    </Meter>
  );
}

/** The handle every `lucide-animated` icon exposes. */
interface AnimatedIconHandle {
  startAnimation: () => void;
  stopAnimation: () => void;
}

type AnimatedIconComponent = ComponentType<
  {
    size?: number;
    animateOnHover?: boolean;
    className?: string;
  } & RefAttributes<AnimatedIconHandle>
>;

/**
 * A `lucide-animated` icon that plays on hover of its own row or card (the
 * nearest `group/anim` ancestor) and whenever `playKey` changes, for example
 * after a refresh or a state change. Decorative: hidden from assistive tech.
 */
function AnimatedIcon({
  icon: Icon,
  size = 18,
  playKey,
  className,
}: {
  icon: AnimatedIconComponent;
  size?: number;
  playKey?: unknown;
  className?: string;
}) {
  const ref = useRef<AnimatedIconHandle>(null);
  const host = useRef<HTMLSpanElement>(null);
  const calm = useCalmMotion();
  useEffect(() => {
    if (calm || playKey === undefined) return;
    ref.current?.startAnimation();
  }, [playKey, calm]);
  useEffect(() => {
    const group = host.current?.closest("[data-anim-group]");
    if (!group || calm) return;
    const start = () => ref.current?.startAnimation();
    const stop = () => ref.current?.stopAnimation();
    group.addEventListener("pointerenter", start);
    group.addEventListener("pointerleave", stop);
    group.addEventListener("focusin", start);
    group.addEventListener("focusout", stop);
    return () => {
      group.removeEventListener("pointerenter", start);
      group.removeEventListener("pointerleave", stop);
      group.removeEventListener("focusin", start);
      group.removeEventListener("focusout", stop);
    };
  }, [calm]);
  return (
    <span ref={host} aria-hidden="true" className={cn("inline-flex shrink-0", className)}>
      <Icon ref={ref} size={size} animateOnHover={false} />
    </span>
  );
}

/**
 * A health tile: one big value, a word, and a meter or line. The whole tile
 * links to its details; its icon plays on hover.
 */
export function HealthTile({
  label,
  icon,
  value,
  word,
  wordTone = "ok",
  children,
  to,
  hash,
}: {
  label: string;
  icon: Parameters<typeof AnimatedIcon>[0]["icon"];
  value: ReactNode;
  word: string;
  wordTone?: Tone;
  children?: ReactNode;
  to: string;
  hash?: string;
}) {
  return (
    <Link
      to={to}
      hash={hash}
      data-anim-group
      className="group flex w-full flex-col gap-3 rounded-panel border border-border bg-surface p-5 text-start no-underline matte-surface transition-[border-color,transform,box-shadow] duration-200 hover:-translate-y-0.5 hover:border-border-strong/70 hover:shadow-[0_8px_24px_-12px_rgba(0,0,0,0.5)] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus motion-reduce:transition-none motion-reduce:hover:translate-y-0"
    >
      <span className="flex items-center justify-between gap-2 text-sm font-medium text-muted-foreground">
        <span className="flex items-center gap-2">
          <AnimatedIcon
            icon={icon}
            size={18}
            className="text-muted-foreground group-hover:text-foreground"
          />
          {label}
        </span>
        <span className={cn("text-xs font-medium", wordToneText[wordTone])}>{word}</span>
      </span>
      <span className="text-[30px] font-semibold leading-9 tracking-[-0.02em] text-foreground">
        {value}
      </span>
      {children}
    </Link>
  );
}
