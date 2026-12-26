import { useState, useLayoutEffect } from 'react'
import type { Entity, Relationship } from '../../types'
import { hashHue } from './tokens'

interface Props {
  rels: Relationship[]
  entities: Entity[]
  show: boolean
  focusedRelId?: string | null
}

interface PathInfo {
  id: string
  d: string
  hue: number
  focused: boolean
}

export default function RelationshipOverlay({ rels, entities, show, focusedRelId }: Props) {
  const [paths, setPaths] = useState<PathInfo[]>([])
  const [box, setBox] = useState({ w: 0, h: 0 })

  useLayoutEffect(() => {
    if (!show) { setPaths([]); return }

    const compute = () => {
      const doc = document.querySelector('.doc')
      if (!doc) return
      const docRect = doc.getBoundingClientRect()
      setBox({ w: docRect.width, h: (doc as HTMLElement).scrollHeight })

      // Key the marks by entity value, not by DOM text: a deobfuscated IoC
      // ("evil.com") is shown as "evil[.]com" in the document, so its text
      // never matches the relationship's source_value/target_value (#629).
      const idToValue = new Map(entities.map(e => [e.id, e.value]))
      const marks = document.querySelectorAll<HTMLElement>('.doc mark[data-eid]')
      // A Map, not an object: a value such as "constructor" or "__proto__" would
      // find Object.prototype's property instead of a mark.
      const valueRect = new Map<string, DOMRect>()
      marks.forEach(m => {
        const eid = m.dataset.eid ?? ''
        const val = idToValue.get(eid) ?? m.textContent ?? ''
        const key = val.toLowerCase()
        if (!valueRect.has(key)) valueRect.set(key, m.getBoundingClientRect())
      })

      const relevant = rels.filter(r => r.accepted !== false)
      const newPaths: PathInfo[] = []

      for (const r of relevant) {
        const srcRect = valueRect.get(r.source_value.toLowerCase())
        const tgtRect = valueRect.get(r.target_value.toLowerCase())
        if (!srcRect || !tgtRect) continue

        const x1 = srcRect.left + srcRect.width / 2 - docRect.left
        const y1 = srcRect.bottom - docRect.top + 2
        const x2 = tgtRect.left + tgtRect.width / 2 - docRect.left
        const y2 = tgtRect.top - docRect.top - 2

        const dy = y2 - y1
        const dx = x2 - x1
        const sideways = Math.abs(dy) < 24
        let d: string

        if (sideways) {
          const lift = 14 + Math.abs(dx) * 0.08
          d = `M ${x1} ${y1} C ${x1} ${y1 + lift}, ${x2} ${y2 + lift}, ${x2} ${y2}`
        } else {
          const gutterX = Math.max(-32, Math.min(x1, x2) - 28)
          d = `M ${x1} ${y1}
               C ${x1} ${y1 + 14}, ${gutterX} ${y1 + 14}, ${gutterX} ${y1 + 18}
               L ${gutterX} ${y2 - 18}
               C ${gutterX} ${y2 - 14}, ${x2} ${y2 - 14}, ${x2} ${y2}`
        }
        newPaths.push({
          id: r.id,
          d,
          hue: hashHue(r.relationship_type),
          focused: focusedRelId === r.id,
        })
      }
      setPaths(newPaths)
    }

    compute()
    const docEl = document.querySelector('.doc')
    if (!docEl) return
    // A scroll fires many times per frame: recompute once per animation frame (#1629).
    let frame = 0
    const schedule = () => {
      if (!frame) frame = requestAnimationFrame(() => { frame = 0; compute() })
    }
    const ro = new ResizeObserver(compute)
    ro.observe(docEl)
    window.addEventListener('scroll', schedule, true)
    window.addEventListener('resize', schedule)
    return () => {
      ro.disconnect()
      window.removeEventListener('scroll', schedule, true)
      window.removeEventListener('resize', schedule)
      if (frame) cancelAnimationFrame(frame)
    }
  }, [rels, entities, show, focusedRelId])

  if (!show) return null

  return (
    <svg className="rel-overlay" style={{ width: box.w, height: box.h }}>
      <defs>
        {paths.map(p => (
          <marker
            key={`m-${p.id}`}
            id={`arrowhead-${p.id}`}
            viewBox="0 0 10 10" refX="9" refY="5"
            markerWidth="6" markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill={`oklch(0.58 0.16 ${p.hue})`} />
          </marker>
        ))}
      </defs>
      {paths.map(p => (
        <g key={p.id} className={`rel-arrow ${p.focused ? 'focused' : ''}`}>
          <path
            d={p.d}
            fill="none"
            stroke={`oklch(0.58 0.16 ${p.hue})`}
            strokeWidth={p.focused ? 2.4 : 1.4}
            strokeOpacity={p.focused ? 1 : 0.55}
            strokeLinecap="round"
            markerEnd={`url(#arrowhead-${p.id})`}
          />
        </g>
      ))}
    </svg>
  )
}
