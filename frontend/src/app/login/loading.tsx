export default function LoginLoading() {
  return (
    <div
      style={{
        position: 'fixed',
        inset: 0,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: '#05040c',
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
  )
}
