"use client";

import React, { useEffect, useRef } from "react";

export function VigilantScalesCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    const width = 1764;
    const height = 891;
    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const hoverLift = 6;
    const darkness = 0.42;

    const shoulders: [number, number, number, number][] = [
      [-64, 613, 32, 4],
      [64, 562, 45, 0],
      [188, 517, 43, 2],
      [303, 467, 43, 5],
      [417, 421, 46, 17],
      [534, 370, 45, 25],
      [662, 319, 45, 24],
      [785, 264, 45, 24],
      [906, 212, 45, 26],
      [1028, 166, 45, 25],
      [1149, 122, 44, 23],
      [1267, 73, 45, 23],
      [1393, 25, 45, 19],
    ];

    function createPlate([x, y, radius, drift]: [number, number, number, number], index: number) {
      const next = shoulders[index + 1];
      const right = next ? next[0] + next[3] + 39 : width + 50;
      const rim = new Path2D();
      rim.moveTo(right, y - 3);
      rim.lineTo(x + radius + 30, y - 2);
      rim.bezierCurveTo(x + radius * 0.45, y - 2, x + 1, y + 12, x, y + radius);
      rim.bezierCurveTo(
        x - 4,
        y + (height - y) * 0.4,
        x + drift,
        height - 128,
        x + drift,
        height + 55
      );

      const face = new Path2D(rim);
      face.lineTo(right, height + 55);
      face.closePath();
      return { x, y, radius, right, rim, face, glow: 0 };
    }

    const plates = shoulders.map(createPlate);
    let view = { scale: 1, left: 0, top: 0, sx: 1, sy: 1, dpr: 1, rectLeft: 0, rectTop: 0 };
    let hovered = -1;
    let rafId = 0;
    let previousFrame = 0;

    function linear(x1: number, y1: number, x2: number, y2: number, stops: [number, string][]) {
      const gradient = ctx!.createLinearGradient(x1, y1, x2, y2);
      for (const [offset, color] of stops) gradient.addColorStop(offset, color);
      return gradient;
    }

    const stageWash = linear(140, 780, 1560, 90, [
      [0, "#010409"],
      [0.35, "#020710"],
      [0.62, "#051222"],
      [0.85, "#020710"],
      [1, "#010409"],
    ]);

    const idleGrads = plates.map((plate) =>
      linear(plate.x, plate.y, plate.right, height, [
        [0, "#0b223d"],
        [0.48, "#04101f"],
        [1, "#010409"],
      ])
    );

    const activeGrads = plates.map((plate) =>
      linear(plate.x, plate.y, plate.right, height, [
        [0, "#16385c"],
        [0.48, "#04101f"],
        [1, "#010409"],
      ])
    );

    const scheduleFrame = () => {
      if (!rafId) {
        previousFrame = 0;
        rafId = requestAnimationFrame(render);
      }
    };

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 1.25);
      const cw = Math.max(1, Math.round(rect.width || window.innerWidth));
      const ch = Math.max(1, Math.round(rect.height || window.innerHeight));
      if (canvas.width !== Math.round(cw * dpr) || canvas.height !== Math.round(ch * dpr)) {
        canvas.width = Math.round(cw * dpr);
        canvas.height = Math.round(ch * dpr);
      }
      const scale = Math.max(cw / width, ch / height);
      const left = (cw - width * scale) * 0.5;
      const top = (ch - height * scale) * 0.5;
      view = { scale, left, top, sx: scale * dpr, sy: scale * dpr, dpr, rectLeft: rect.left, rectTop: rect.top };
      scheduleFrame();
    };

    const hitTest = (clientX: number, clientY: number) => {
      const lx = (clientX - view.rectLeft - view.left) / view.scale;
      const ly = (clientY - view.rectTop - view.top) / view.scale;
      for (let i = plates.length - 1; i >= 0; i--) {
        const p = plates[i];
        if (lx >= p.x - 24 && lx <= p.right + 12 && ly >= p.y - 12 && ly <= height + 20) {
          return i;
        }
      }
      return -1;
    };

    const onPointerMove = (e: PointerEvent) => {
      const next = hitTest(e.clientX, e.clientY);
      if (next !== hovered) {
        hovered = next;
        scheduleFrame();
      }
    };

    const onPointerLeave = () => {
      if (hovered !== -1) {
        hovered = -1;
        scheduleFrame();
      }
    };

    const render = (now: number) => {
      rafId = 0;
      const dt = previousFrame ? Math.min(0.05, (now - previousFrame) / 1000) : 0.016;
      previousFrame = now;

      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.fillStyle = "#010409";
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      ctx.setTransform(view.sx, 0, 0, view.sy, view.left * view.dpr, view.top * view.dpr);
      ctx.fillStyle = stageWash;
      ctx.fillRect(0, 0, width, height);

      let needsMoreFrames = false;

      for (let i = 0; i < plates.length; i++) {
        const plate = plates[i];
        const targetGlow = hovered === i ? 1 : 0;
        const diff = targetGlow - plate.glow;
        if (Math.abs(diff) > 0.004) {
          plate.glow += diff * Math.min(1, dt * 10);
          needsMoreFrames = true;
        } else {
          plate.glow = targetGlow;
        }

        const lift = -plate.glow * hoverLift;
        ctx.save();
        if (lift !== 0) ctx.translate(0, lift);

        ctx.fillStyle = plate.glow > 0.01 ? activeGrads[i] : idleGrads[i];
        ctx.fill(plate.face);

        const shade = Math.max(0.12, darkness * (1 - plate.glow * 0.55));
        ctx.fillStyle = `rgba(1, 4, 10, ${shade.toFixed(3)})`;
        ctx.fill(plate.face);

        ctx.lineWidth = 1.25 + plate.glow * 0.75;
        ctx.strokeStyle =
          plate.glow > 0.01
            ? `rgba(125, 178, 232, ${(0.24 + plate.glow * 0.34).toFixed(3)})`
            : "rgba(74, 118, 166, 0.16)";
        ctx.stroke(plate.rim);

        ctx.restore();
      }

      if (needsMoreFrames && !reducedMotion.matches) {
        rafId = requestAnimationFrame(render);
      }
    };

    resize();
    window.addEventListener("resize", resize, { passive: true });
    window.addEventListener("pointermove", onPointerMove, { passive: true });
    window.addEventListener("pointerleave", onPointerLeave, { passive: true });

    return () => {
      if (rafId) cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerleave", onPointerLeave);
    };
  }, []);

  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden" data-scales aria-hidden="true">
      <div className="h-full w-full">
        <canvas ref={canvasRef} className="block h-full w-full" />
      </div>
    </div>
  );
}
