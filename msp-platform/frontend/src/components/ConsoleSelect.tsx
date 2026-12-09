import { Children, isValidElement, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type SelectHTMLAttributes } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

type Props = Omit<SelectHTMLAttributes<HTMLSelectElement>, "multiple" | "size">;
type Option = { value: string; label: string; disabled: boolean };

function textOf(node: ReactNode): string {
  return Children.toArray(node).map(child => isValidElement<{ children?: ReactNode }>(child) ? textOf(child.props.children) : String(child)).join("");
}

/** Styled single-select with native form values, full keyboard support, and change/validation behavior. */
export function ConsoleSelect({
  children,
  id,
  value,
  defaultValue,
  disabled,
  className = "",
  onChange,
  onInvalid,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-describedby": ariaDescribedBy,
  ...props
}: Props) {
  const generatedId = useId();
  const controlId = id || `select-${generatedId}`;
  const options: Option[] = Children.toArray(children)
    .filter(isValidElement<{ value?: string; disabled?: boolean; children?: ReactNode }>)
    .map(child => ({
      value: String(child.props.value ?? textOf(child.props.children)),
      label: textOf(child.props.children),
      disabled: !!child.props.disabled,
    }));
  const [localValue, setLocalValue] = useState(String(defaultValue ?? options[0]?.value ?? ""));
  const selectedValue = value === undefined ? localValue : String(value);
  const selected = options.find(option => option.value === selectedValue);
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [invalid, setInvalid] = useState(false);
  const [label, setLabel] = useState(ariaLabel);
  const [position, setPosition] = useState({ top: 0, left: 0, width: 0, maxHeight: 300 });
  const root = useRef<HTMLSpanElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const native = useRef<HTMLSelectElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const search = useRef({ text: "", time: 0 });

  useEffect(() => {
    if (ariaLabel) {
      setLabel(ariaLabel);
      return;
    }
    const labels = [...new Set([...Array.from(trigger.current?.labels ?? []), ...Array.from(native.current?.labels ?? [])])];
    setLabel(labels.length ? labels.map(item => {
      const copy = item.cloneNode(true) as HTMLElement;
      copy.querySelectorAll(".console-select").forEach(element => element.remove());
      return copy.textContent?.trim();
    }).join(" ") : undefined);
  }, [ariaLabel, id]);

  useLayoutEffect(() => {
    if (!open) return;
    function place() {
      if (!trigger.current) return;
      const rect = trigger.current.getBoundingClientRect();
      const below = window.innerHeight - rect.bottom - 12;
      const above = rect.top - 12;
      const height = Math.min(300, Math.max(below, above));
      const upwards = below < Math.min(200, options.length * 38 + 8) && above > below;
      const actualHeight = Math.min(height, options.length * 38 + 8);
      setPosition({
        top: upwards ? rect.top - actualHeight - 4 : rect.bottom + 4,
        left: Math.max(8, Math.min(rect.left, window.innerWidth - rect.width - 8)),
        width: Math.min(rect.width, window.innerWidth - 16),
        maxHeight: Math.max(60, upwards ? Math.min(300, above) : Math.min(300, below)),
      });
    }
    place();
    const outside = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node) && !menu.current?.contains(event.target as Node)) setOpen(false);
    };
    const scroll = (event: Event) => {
      if (!menu.current?.contains(event.target as Node)) place();
    };
    document.addEventListener("pointerdown", outside);
    window.addEventListener("resize", place);
    window.addEventListener("scroll", scroll, true);
    return () => {
      document.removeEventListener("pointerdown", outside);
      window.removeEventListener("resize", place);
      window.removeEventListener("scroll", scroll, true);
    };
  }, [open, options.length]);

  useEffect(() => {
    if (open) menu.current?.querySelector(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active, open]);

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  function firstEnabledIndex() {
    return Math.max(0, options.findIndex(option => !option.disabled));
  }

  function lastEnabledIndex() {
    for (let i = options.length - 1; i >= 0; i--) {
      if (!options[i].disabled) return i;
    }
    return 0;
  }

  function show() {
    if (!options.length) return;
    const index = options.findIndex(option => option.value === selectedValue && !option.disabled);
    setActive(index >= 0 ? index : firstEnabledIndex());
    setOpen(true);
  }

  function choose(option: Option) {
    if (option.disabled || !native.current || native.current.matches(":disabled")) return;
    setInvalid(false);
    setLocalValue(option.value);
    native.current.value = option.value;
    native.current.dispatchEvent(new Event("change", { bubbles: true }));
    setOpen(false);
    trigger.current?.focus();
  }

  function move(step: number) {
    if (!options.length) return;
    const direction = step >= 0 ? 1 : -1;
    const magnitude = Math.abs(step);
    let next = active;
    if (magnitude > 1) {
      const clamped = Math.max(0, Math.min(options.length - 1, active + step));
      for (let idx = clamped; idx >= 0 && idx < options.length; idx += direction) {
        if (!options[idx].disabled) {
          setActive(idx);
          return;
        }
      }
      setActive(direction > 0 ? lastEnabledIndex() : firstEnabledIndex());
      return;
    }
    for (let count = 0; count < options.length; count++) {
      next = (next + direction + options.length) % options.length;
      if (!options[next].disabled) {
        setActive(next);
        break;
      }
    }
  }

  const describedBy = [ariaDescribedBy, invalid && `${controlId}-error`].filter(Boolean).join(" ") || undefined;

  return (
    <span className={`console-select ${className}`} ref={root}>
      <button
        id={controlId}
        ref={trigger}
        type="button"
        role="combobox"
        className="console-select-trigger"
        disabled={disabled}
        aria-label={label}
        aria-labelledby={ariaLabelledBy}
        aria-describedby={describedBy}
        aria-required={props.required}
        aria-invalid={invalid || undefined}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={open ? `${controlId}-list` : undefined}
        aria-activedescendant={open && options[active] ? `${controlId}-option-${active}` : undefined}
        onClick={() => (open ? setOpen(false) : show())}
        onBlur={event => {
          if (!menu.current?.contains(event.relatedTarget as Node | null)) setOpen(false);
        }}
        onKeyDown={event => {
          if (event.altKey && event.key === "ArrowDown") {
            event.preventDefault();
            if (!open) show();
          } else if (event.altKey && event.key === "ArrowUp") {
            if (open) {
              event.preventDefault();
              setOpen(false);
            }
          } else if (["ArrowDown", "ArrowUp", "Home", "End", "PageDown", "PageUp"].includes(event.key)) {
            event.preventDefault();
            if (!open) {
              show();
            } else if (event.key === "Home") {
              setActive(firstEnabledIndex());
            } else if (event.key === "End") {
              setActive(lastEnabledIndex());
            } else if (event.key === "PageDown") {
              move(5);
            } else if (event.key === "PageUp") {
              move(-5);
            } else {
              move(event.key === "ArrowDown" ? 1 : -1);
            }
          } else if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            if (open && options[active]) choose(options[active]);
            else show();
          } else if (event.key === "Escape") {
            if (open) {
              event.preventDefault();
              event.stopPropagation();
              setOpen(false);
            }
          } else if (event.key === "Tab") {
            setOpen(false);
          } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
            const now = Date.now();
            search.current.text = now - search.current.time > 600 ? event.key : search.current.text + event.key;
            search.current.time = now;
            const index = options.findIndex(option => !option.disabled && option.label.toLowerCase().startsWith(search.current.text.toLowerCase()));
            if (index >= 0) {
              event.preventDefault();
              if (!open) setOpen(true);
              setActive(index);
            }
          }
        }}
      >
        <span>{selected?.label || "Select an option"}</span>
        <ChevronDown aria-hidden="true" size={16} className={open ? "is-open" : undefined} />
      </button>
      <select
        {...props}
        id={`${controlId}-native`}
        ref={native}
        className="console-select-native"
        tabIndex={-1}
        aria-hidden="true"
        value={value === undefined ? undefined : value}
        defaultValue={value === undefined ? defaultValue : undefined}
        disabled={disabled}
        onChange={event => {
          setLocalValue(event.target.value);
          setInvalid(false);
          onChange?.(event);
        }}
        onInvalid={event => {
          event.preventDefault();
          setInvalid(true);
          trigger.current?.focus();
          onInvalid?.(event);
        }}
      >
        {children}
      </select>
      {invalid && <span id={`${controlId}-error`} role="alert" className="console-select-error">Select an option.</span>}
      {open && createPortal(
        <div id={`${controlId}-list`} ref={menu} role="listbox" aria-label={label} className="console-select-menu" style={position}>
          {options.map((option, index) => (
            <div
              key={`${option.value}-${index}`}
              id={`${controlId}-option-${index}`}
              role="option"
              aria-selected={option.value === selectedValue}
              aria-disabled={option.disabled || undefined}
              data-index={index}
              className={`console-select-option${active === index ? " is-active" : ""}${option.value === selectedValue ? " is-selected" : ""}`}
              onPointerMove={() => {
                if (!option.disabled) setActive(index);
              }}
              onMouseDown={event => event.preventDefault()}
              onClick={() => choose(option)}
            >
              <span>{option.label}</span>
              {option.value === selectedValue && <Check size={16} aria-hidden="true" />}
            </div>
          ))}
        </div>,
        document.body,
      )}
    </span>
  );
}
