'use client'

import { useState, useEffect, useCallback } from 'react'
import { useRouter } from 'next/navigation'

export default function CoverPage() {
  const router = useRouter()
  const [loaded, setLoaded] = useState(false)
  const [mounted, setMounted] = useState(true)
  const [navigating, setNavigating] = useState(false)
  const [stage, setStage] = useState<'intro' | 'landing'>('intro')

  const goToLogin = useCallback(() => {
    setNavigating(true)
    // Let the browser paint the liquid-glass 3-dot slab before starting route navigation
    setTimeout(() => {
      router.push('/login')
    }, 60)
  }, [router])

  useEffect(() => {
    router.prefetch('/login')
    const fallback = setTimeout(() => setLoaded(true), 2500)
    return () => clearTimeout(fallback)
  }, [router])

  useEffect(() => {
    if (!loaded) return
    const timer = setTimeout(() => setMounted(false), 450)
    return () => clearTimeout(timer)
  }, [loaded])

  useEffect(() => {
    const onMessage = (e: MessageEvent) => {
      if (e.data && e.data.type === 'VIGILANT_GO_LANDING') {
        setStage('landing')
      } else if (e.data && e.data.type === 'VIGILANT_GO_LOGIN') {
        goToLogin()
      }
    }
    window.addEventListener('message', onMessage)
    return () => window.removeEventListener('message', onMessage)
  }, [goToLogin])

  const showOverlay = mounted || navigating

  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        width: '100vw',
        height: '100vh',
        background: '#05040c',
        overflow: 'hidden',
      }}
    >
      <style>{`
        @keyframes v-dot-pop {
          0%, 60%, 100% {
            transform: translateY(0) scale(0.78);
            opacity: 0.35;
          }
          28% {
            transform: translateY(-7px) scale(1.22);
            opacity: 1;
          }
        }
      `}</style>

      <iframe
        src={stage === 'intro' ? '/intro-fabric/index.html' : '/cover/index.html?p=1&skip=1'}
        title="Vigilant"
        onLoad={() => setTimeout(() => setLoaded(true), 300)}
        style={{
          width: '100%',
          height: '100%',
          border: 'none',
          display: 'block',
          opacity: loaded ? 1 : 0,
          transition: 'opacity 0.45s cubic-bezier(0.22, 1, 0.36, 1)',
        }}
      />

      {showOverlay && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 9999,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            background: navigating
              ? 'rgba(4, 6, 14, 0.52)'
              : 'rgba(5, 4, 12, 0.72)',
            backdropFilter: 'blur(18px) saturate(1.6)',
            WebkitBackdropFilter: 'blur(18px) saturate(1.6)',
            opacity: navigating || !loaded ? 1 : 0,
            pointerEvents: navigating || !loaded ? 'auto' : 'none',
            transition: 'opacity 0.2s cubic-bezier(0.22, 1, 0.36, 1)',
          }}
        >
          {/* Sleek Liquid-Glass Slab */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: 12,
              padding: '18px 34px',
              borderRadius: 999,
              background: 'rgba(255, 255, 255, 0.03)',
              backdropFilter: 'blur(14px) saturate(1.8) brightness(1.08)',
              WebkitBackdropFilter: 'blur(14px) saturate(1.8) brightness(1.08)',
              border: '1px solid rgba(255, 255, 255, 0.14)',
              boxShadow:
                'inset 0 1px 0 rgba(255, 255, 255, 0.24), inset 0 -1px 0 rgba(255, 255, 255, 0.05), 0 18px 48px rgba(0, 0, 0, 0.55)',
            }}
          >
            {[0, 1, 2].map((i) => (
              <span
                key={i}
                style={{
                  width: 9,
                  height: 9,
                  borderRadius: '50%',
                  background: 'linear-gradient(180deg, #ffffff 0%, #94a3b8 100%)',
                  boxShadow: '0 0 12px rgba(255, 255, 255, 0.45)',
                  animation: 'v-dot-pop 1.05s cubic-bezier(0.22, 1, 0.36, 1) infinite',
                  animationDelay: `${i * 0.16}s`,
                }}
              />
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
