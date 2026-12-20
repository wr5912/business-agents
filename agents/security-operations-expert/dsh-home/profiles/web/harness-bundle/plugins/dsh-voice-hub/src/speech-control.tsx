import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from 'react'

/*! Fluent System Icons · Read Aloud 20 Regular
 * Copyright (c) 2020 Microsoft Corporation. MIT license, see LICENSE.
 * microsoft/fluentui-system-icons at 3d47c10e5b3d3d10ba054f6a9b490debf44da6b8
 */
export function AutoSummaryIcon() {
  return (
    <svg width="20" height="20" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
      <path d="M12.0611 2.26066C12.1933 2.01824 12.497 1.92892 12.7394 2.06115C14.6532 3.10503 17.4722 5.22245 17.9969 9.94475C18.0274 10.2192 17.8296 10.4664 17.5552 10.4969C17.2807 10.5274 17.0335 10.3296 17.003 10.0552C16.5277 5.77762 14.0134 3.89511 12.2606 2.93903C12.0182 2.8068 11.9288 2.50308 12.0611 2.26066ZM8.46285 4.31074C8.38598 4.12283 8.20311 4.00006 8.00009 4.00006C7.79706 4.00006 7.61419 4.12283 7.53732 4.31074L3.03736 15.3106C2.9328 15.5661 3.05523 15.8581 3.31081 15.9626C3.56639 16.0672 3.85834 15.9448 3.9629 15.6892L5.50011 11.9316V11.9999H10.5001V11.9316L12.0373 15.6892C12.1418 15.9448 12.4338 16.0672 12.6894 15.9626C12.9449 15.8581 13.0674 15.5661 12.9628 15.3106L8.46285 4.31074ZM10.1189 10.9999H5.88124L8.00009 5.82057L10.1189 10.9999ZM12.2481 4.56592C12.0083 4.42892 11.7029 4.51222 11.5659 4.75197C11.4289 4.99173 11.5122 5.29715 11.7519 5.43415C13.3508 6.34776 14.2739 7.95271 14.505 9.57068C14.5441 9.84404 14.7973 10.034 15.0707 9.99493C15.344 9.95588 15.534 9.70262 15.4949 9.42926C15.2261 7.54728 14.1492 5.65228 12.2481 4.56592Z" />
    </svg>
  )
}

export function ReplySpeechIcon({ active }: { active: boolean }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {active
        ? <rect x="7" y="7" width="10" height="10" rx="1.5" />
        : <>
          <path d="M11.5 5.5 7 9H4.5a1 1 0 0 0-1 1v4a1 1 0 0 0 1 1H7l4.5 3.5v-13Z" />
          <path d="M15.5 9a4.5 4.5 0 0 1 0 6" />
          <path d="M18 6.5a8 8 0 0 1 0 11" />
        </>}
    </svg>
  )
}

function SpeechTooltip({ anchor, label, description }: {
  anchor: RefObject<HTMLButtonElement | null>
  label: string
  description?: string
}) {
  const tooltip = useRef<HTMLSpanElement>(null)
  useLayoutEffect(() => {
    const trigger = anchor.current
    const panel = tooltip.current
    if (!trigger || !panel) return
    panel.showPopover?.()
    const place = () => {
      const anchor = trigger.getBoundingClientRect()
      const { offsetWidth, offsetHeight } = panel
      const margin = 8
      const { clientWidth, clientHeight } = document.documentElement
      const left = anchor.left + (anchor.width - offsetWidth) / 2
      const top = anchor.bottom + offsetHeight <= clientHeight - margin ? anchor.bottom : anchor.top - offsetHeight
      panel.style.left = `${Math.max(margin, Math.min(left, clientWidth - offsetWidth - margin))}px`
      panel.style.top = `${Math.max(margin, top)}px`
    }
    place()
    window.addEventListener('resize', place)
    window.addEventListener('scroll', place, true)
    return () => {
      panel.hidePopover?.()
      window.removeEventListener('resize', place)
      window.removeEventListener('scroll', place, true)
    }
  }, [anchor, label, description])

  return (
    <span ref={tooltip} popover="manual" aria-hidden="true" data-dshvm-speech-tooltip=""
        style={{
          position: 'fixed', inset: 'auto', margin: 0, boxSizing: 'border-box',
          width: 'max-content', maxWidth: 'min(280px, calc(100vw - 16px))', padding: '6px 8px',
          border: '1px solid var(--dsw-alias-border-l2, currentColor)', borderRadius: 6,
          background: 'var(--dsw-alias-bg-layer-2, Canvas)', color: 'var(--dsw-alias-label-primary, CanvasText)',
          boxShadow: '0 2px 8px rgb(0 0 0 / 18%)', fontSize: 12, lineHeight: 1.4, zIndex: 20,
        }}>
        {label}
        {description && <span style={{ display: 'block' }}>{description}</span>}
      </span>
  )
}

interface SpeechControlProps {
  label: string
  description?: string
  checked?: boolean
  messageId?: string
  active: boolean
  onAction: () => Promise<unknown>
  children: ReactNode
}

export function SpeechControl({ label, description, checked, messageId, active, onAction, children }: SpeechControlProps) {
  const descriptionId = useId()
  const button = useRef<HTMLButtonElement>(null)
  const requestInFlight = useRef(false)
  const [pending, setPending] = useState(false)
  const [hovered, setHovered] = useState(false)
  const [keyboardFocused, setKeyboardFocused] = useState(false)
  const [dismissed, setDismissed] = useState(false)
  const open = (hovered || keyboardFocused) && !dismissed
  const isSwitch = checked !== undefined
  const size = isSwitch ? 32 : 28

  useEffect(() => {
    if (!open) return
    const dismiss = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setDismissed(true)
    }
    document.addEventListener('keydown', dismiss)
    return () => document.removeEventListener('keydown', dismiss)
  }, [open])

  return (
    <span style={{ display: 'inline-flex', flex: 'none' }}
      onPointerEnter={event => {
        if (event.pointerType === 'touch') return
        setHovered(true)
        setDismissed(false)
      }}
      onPointerLeave={() => setHovered(false)}>
      <button ref={button} type="button"
        data-dshvm={isSwitch ? 'speaker' : 'reply-speaker'} data-dshvm-message-id={messageId}
        role={isSwitch ? 'switch' : undefined} aria-checked={checked}
        aria-label={label} aria-describedby={description ? descriptionId : undefined}
        aria-disabled={pending || undefined}
        onFocus={event => {
          if (!event.currentTarget.matches(':focus-visible')) return
          setKeyboardFocused(true)
          setDismissed(false)
        }}
        onBlur={() => setKeyboardFocused(false)}
        onClick={async () => {
          if (requestInFlight.current) return
          requestInFlight.current = true
          setPending(true)
          try {
            await onAction()
          } finally {
            requestInFlight.current = false
            setPending(false)
          }
        }}
        style={{
          display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
          boxSizing: 'border-box', width: size, height: size, padding: 0,
          border: checked ? '1px solid currentColor' : 0, borderRadius: isSwitch ? 999 : 6,
          background: checked ? 'color-mix(in srgb, currentColor 8%, transparent)' : 'transparent',
          cursor: pending ? 'wait' : 'pointer',
          color: active ? 'var(--dsw-alias-brand-primary)' : isSwitch ? 'var(--dsw-alias-label-primary)' : 'var(--dsw-alias-label-secondary)',
          outline: keyboardFocused ? '2px solid var(--dsw-alias-label-primary, currentColor)' : undefined,
          outlineOffset: 2,
        }}>
        {children}
      </button>
      {description && <span id={descriptionId} hidden>{description}</span>}
      {open && <SpeechTooltip anchor={button} label={label} description={description} />}
    </span>
  )
}
