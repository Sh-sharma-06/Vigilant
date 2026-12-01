(() => {
  const wordCanvas = document.querySelector("#wordmark");
  const introCanvas = document.querySelector("#intro-visual");
  const replay = document.querySelector("[data-replay]");
  const playButton = document.querySelector("[data-intro-play]");
  const heading = document.querySelector(".hero h1");
  const captions = document.querySelector(".captions");
  const captionLines = Array.from(captions.querySelectorAll("[data-caption]"));
  const captionText = captionLines.map(line => line.textContent);
  const track = document.querySelector(".scroll-track");
  const scrollHint = document.querySelector(".scroll-hint");
  const wordContext = wordCanvas.getContext("2d");
  const ctx = introCanvas.getContext("2d");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const body = document.body;
  const cream = "#ffecd0";

  if (!wordContext || !ctx) {
    body.classList.remove("intro-running");
    replay.hidden = playButton.hidden = track.hidden = true;
    return;
  }

  // The letter curves are the same ones used by the still wordmark.
  const v = new Path2D("M269 224H300.5L318.4 287L336.7 224H367.8L335.8 316H300.1Z");
  const curvedLetters = [
    // g
    "M481 232H503C503 243 498 249 488 253C493 257 495 262 495 268"
      + "C495 282 482 290 459 290H454C450 290 448 292 448 294"
      + "C448 297 450 298 454 298H479C495 298 504 307 504 321"
      + "C504 335 491 344 473 344H438C425 344 416 337 416 327"
      + "C416 320 420 315 427 312C422 308 420 303 420 299"
      + "C420 292 425 286 432 283C426 278 423 273 423 267"
      + "C423 253 436 245 458 245C464 245 468 245 471 246C477 242 480 237 481 232Z"
      + "M458.5 259C452 259 449 262 449 267S453 275 459 275"
      + "C465 275 469 272 469 267S465 259 458.5 259Z"
      + "M450 316H468C473 316 476 318.5 476 322.5S473 329 468 329H450"
      + "C444 329 441 326.5 441 322.5S444 316 450 316Z",
    // a
    "M635 245C660 245 672.5 254 672.5 270V294C672.5 298 676 299 682 299"
      + "V314C677 316 670 317 665 317C655 317 650 314 647 309"
      + "C639 315 632 317 621 317C605 317 596.5 309 596.5 296"
      + "C596.5 280 608 274 644.7 271.5V268C644.7 264.5 641 262 635 262"
      + "C629 262 626 264 625 268H599C599 254 613 245 635 245Z"
      + "M645.5 285C630 285 623 288 623 294C623 298 627 300 632 300"
      + "C640 300 645.5 296 645.5 289Z",
    // n
    "M689.5 246H712L714 256C721 248 729 245 738 245"
      + "C753 245 763 253 763 269V316H736V275C736 268 733 265.5 727 265.5"
      + "C721 265.5 716.5 270 716.5 276V316H689.5Z",
    // t
    "M790 224H811V246H826V264H811V294C811 298 813 299.5 817.5 299.5"
      + "H825.5V315C820 316 815 317 809 317C791 317 783 310 783 296"
      + "V264H773V246H784.5Z"
  ];
  const dotAndStem = x => {
    const path = new Path2D();
    path.rect(x, 219, 27, 18);
    path.rect(x, 246, x === 380 ? 27.5 : 27, 70);
    return path;
  };
  const l = new Path2D();
  l.rect(557, 219, 27.5, 97);
  const letters = [v, dotAndStem(380), new Path2D(curvedLetters[0]), dotAndStem(513), l,
    ...curvedLetters.slice(1).map(curves => new Path2D(curves))];
  const centers = [318.4, 393.5, 460, 526.5, 570.75, 639, 726, 800];
  const logoCenterY = 270;
  const logoHeight = 92;
  const glyphCenterY = 282;

  wordContext.setTransform(2, 0, 0, 2, -536, -436);
  const staticGlass = wordContext.createLinearGradient(0, 220, 0, 320);
  staticGlass.addColorStop(0, "rgba(246, 228, 198, 0.80)");
  staticGlass.addColorStop(0.5, "rgba(226, 198, 160, 0.58)");
  staticGlass.addColorStop(1, "rgba(242, 220, 186, 0.72)");
  wordContext.fillStyle = staticGlass;
  wordContext.strokeStyle = "rgba(255, 246, 230, 0.88)";
  wordContext.lineWidth = 1.4;
  for (const letter of letters) {
    wordContext.fill(letter, "evenodd");
    wordContext.stroke(letter);
  }

  const timeline = {
    shrink: 0.49, threeQuarter: 1.57, fill: 1.86, formed: 2.14,
    cooled: 2.60, dip: 2.51, dipEnd: 3.58, dockStart: 2.83, dock: 3.78,
    letters: 3.43, captions: 3.85, captionsDone: 4.58, finish: 5.12
  };

  function progress(start, end, value) {
    return Math.max(0, Math.min(1, (value - start) / (end - start)));
  }

  function smooth(time) {
    return time * time * (3 - 2 * time);
  }

  function smoothFlight(time) {
    return time ** 3 * (10 + time * (-15 + 6 * time));
  }

  function mix(start, end, amount) {
    return start + (end - start) * amount;
  }

  function rampElapsed(time, start, end) {
    const phase = progress(start, end, time);
    // Integral of smoothstep, so each change of speed has a soft arrival.
    return (end - start) * phase ** 3 * (1 - phase * 0.5) + Math.max(0, time - end);
  }

  // Map the same poses to a quicker build, a held impact, and a gathering release.
  function playbackClock(time) {
    const impact = timeline.dip;
    const pacedTime = 0.74 * time
      + 0.11 * rampElapsed(time, 1.27, 1.80)
      + 0.15 * rampElapsed(time, impact - 0.32, impact)
      - 0.20 * rampElapsed(time, impact + 0.38, impact + 0.91)
      + 0.10 * rampElapsed(time, timeline.finish - 0.29, timeline.finish);
    return pacedTime * 8200 / timeline.finish;
  }

  function playbackPosition(clock) {
    if (clock >= playbackClock(timeline.finish)) return 1;
    let low = 0;
    let high = timeline.finish;
    for (let step = 0; step < 19; step++) {
      const middle = (low + high) * 0.5;
      if (playbackClock(middle) < clock) low = middle;
      else high = middle;
    }
    return (low + high) * 0.5 / timeline.finish;
  }

  function back(time, amount) {
    const delta = time - 1;
    return 1 + (amount + 1) * delta ** 3 + amount * delta ** 2;
  }

  function logoScale(time, viewportHeight, finalScale, glyphHeight) {
    const fullHeight = viewportHeight / glyphHeight;
    const dockSize = Math.max(finalScale, fullHeight * 0.42);
    if (time <= timeline.threeQuarter) {
      const settling = smooth(progress(timeline.shrink, timeline.threeQuarter, time));
      return fullHeight * mix(1.43, 0.75, settling);
    }
    if (time < timeline.dockStart) {
      const settling = smooth(progress(timeline.threeQuarter, timeline.dockStart, time));
      return mix(fullHeight * 0.75, dockSize, settling);
    }
    return mix(dockSize, finalScale, smooth(progress(timeline.dockStart, timeline.dock, time)));
  }

  function glowSprite(size, stops) {
    const sprite = document.createElement("canvas");
    sprite.width = sprite.height = size;
    const pen = sprite.getContext("2d");
    const middle = size / 2;
    const gradient = pen.createRadialGradient(middle, middle, 0, middle, middle, middle);
    for (const [offset, color] of stops) gradient.addColorStop(offset, color);
    pen.fillStyle = gradient;
    pen.fillRect(0, 0, size, size);
    return sprite;
  }

  const spark = glowSprite(64, [
    [0, "#edfcff"], [0.13, "#7bdeff"], [0.28, "rgba(31,174,255,.82)"],
    [0.54, "rgba(0,107,255,.29)"], [1, "rgba(0,77,250,0)"]
  ]);
  const warmSpark = glowSprite(64, [
    [0, "#fff1d7"], [0.17, "#ffe6c4"], [0.31, "rgba(128,218,255,.79)"],
    [0.52, "rgba(0,134,255,.28)"], [1, "rgba(0,77,250,0)"]
  ]);
  const halo = glowSprite(128, [
    [0, "rgba(0,109,255,.31)"], [0.55, "rgba(0,76,209,.09)"], [1, "rgba(0,39,164,0)"]
  ]);

  let width = 1;
  let height = 1;
  let visibleProgress = 0;
  let scrollProgress = 0;
  let lastFrame = 0;
  let frame = 0;
  let wordBounds;
  let captionTime = -1;
  let hintOpacity = -1;
  let autoStart = null;
  let autoFrom = 0;
  let dipActive = false;

  function resize() {
    const bounds = introCanvas.getBoundingClientRect();
    width = Math.max(1, bounds.width);
    height = Math.max(1, bounds.height);
    const pixelScale = Math.min(devicePixelRatio || 1, 2, Math.sqrt(3500000 / (width * height)));
    introCanvas.width = Math.max(1, Math.round(width * pixelScale));
    introCanvas.height = Math.max(1, Math.round(height * pixelScale));
    wordBounds = wordCanvas.getBoundingClientRect();
  }

  function makeTrajectories() {
    const trajectories = [];
    ctx.save();
    ctx.resetTransform();
    for (let y = 224; y < 316; y += 3.05) {
      for (let x = 269; x < 368; x += 3.05) {
        const tx = x + (Math.random() - 0.5) * 2.7;
        const ty = y + (Math.random() - 0.5) * 2.7;
        if (!ctx.isPointInPath(v, tx, ty)) continue;

        const angle = Math.random() * Math.PI * 2;
        const fromEdge = Math.random() < 0.14;
        const originX = fromEdge ? 0.5 + Math.cos(angle) * 0.51 : Math.random() * 0.92 + 0.04;
        const originY = fromEdge ? 0.5 + Math.sin(angle) * 0.51 : Math.random() * 0.90 + 0.05;
        const edge = !ctx.isPointInPath(v, tx - 3.4, ty) || !ctx.isPointInPath(v, tx + 3.4, ty)
          || !ctx.isPointInPath(v, tx, ty - 3.4) || !ctx.isPointInPath(v, tx, ty + 3.4);
        const wave = Math.random();
        const early = wave < (edge ? 0.65 : 0.31);
        const late = wave >= (edge ? 0.82 : 0.71);
        const start = early ? mix(0.12, 0.31, Math.random())
          : late ? mix(0.92, 1.24, Math.random())
            : mix(0.24, 0.90, Math.random());
        const travel = early ? mix(0.31, 0.50, Math.random()) : mix(0.61, 0.88, Math.random());
        trajectories.push({
          tx: tx - centers[0], ty: ty - logoCenterY, originX, originY,
          start, travel,
          arc: Math.cos(angle) * mix(0.018, 0.10, Math.random()),
          drift: Math.sin(angle) * mix(0.02, 0.085, Math.random()),
          phase: Math.random() * Math.PI * 2,
          size: mix(2.3, 7.5, Math.random() ** 1.8),
          light: mix(0.59, 0.99, Math.random())
        });
      }
    }
    ctx.restore();
    return trajectories;
  }

  const sparks = makeTrajectories();

  function paintSparks(time, logo) {
    const veil = 1 - smooth(progress(1.98, 2.23, time));
    if (veil <= 0) return;

    for (const dot of sparks) {
      if (time < dot.start) continue;
      const elapsed = time - dot.start;
      const trip = progress(0, dot.travel, elapsed);
      const arrive = smoothFlight(trip);
      const arc = 16 * trip ** 2 * (1 - trip) ** 2;
      const targetX = logo.x + dot.tx * logo.scale;
      const targetY = logo.y + dot.ty * logo.scale;
      const x = mix(dot.originX * width, targetX, arrive) + arc * dot.arc * width;
      const y = mix(dot.originY * height, targetY, arrive) + arc * dot.drift * height;
      const birth = smooth(progress(0, 0.13, elapsed));
      const shimmer = 0.95 + 0.05 * Math.sin(dot.phase + elapsed * 6);
      const landedSize = Math.min(1.42, 0.83 + logo.scale * 0.19);
      const size = dot.size * mix(1, landedSize, arrive);
      const light = birth * shimmer * dot.light * veil;
      const warmth = smooth(progress(0.68, 1, arrive));
      if (warmth < 1) {
        ctx.globalAlpha = light * (1 - warmth);
        ctx.drawImage(spark, x - size, y - size, size * 2, size * 2);
      }
      if (warmth > 0) {
        ctx.globalAlpha = light * warmth;
        ctx.drawImage(warmSpark, x - size, y - size, size * 2, size * 2);
      }
    }
  }

  function paintGlyph(glyph, sourceX, sourceY, x, y, scale, alpha, glow = 0) {
    if (alpha <= 0) return;
    ctx.save();
    ctx.globalAlpha = alpha;
    ctx.translate(x, y);
    ctx.scale(scale, scale);
    ctx.translate(-sourceX, -sourceY);
    const glassGrad = ctx.createLinearGradient(0, 220, 0, 320);
    glassGrad.addColorStop(0, "rgba(246, 228, 198, 0.80)");
    glassGrad.addColorStop(0.5, "rgba(226, 198, 160, 0.58)");
    glassGrad.addColorStop(1, "rgba(242, 220, 186, 0.72)");
    ctx.fillStyle = glassGrad;
    if (glow > 0) {
      ctx.shadowColor = "rgba(255,211,157," + (0.75 * glow) + ")";
      ctx.shadowBlur = 40 * glow * introCanvas.width / width;
    }
    ctx.fill(glyph, "evenodd");
    ctx.shadowBlur = 0;
    ctx.strokeStyle = "rgba(255, 246, 230, 0.88)";
    ctx.lineWidth = 1.5;
    ctx.stroke(glyph);
    ctx.restore();
  }

  function paintCaptions(time) {
    const start = timeline.captions;
    const cue = Math.min(timeline.captionsDone, Math.max(start, time));
    if (cue === captionTime) return;
    captionTime = cue;
    const rule = smooth(progress(start, start + 0.21, cue));
    captions.style.setProperty("--caption-opacity", String(rule));
    captions.style.setProperty("--caption-rule", String(rule));
    const first = progress(start + 0.06, start + 0.37, cue);
    const second = progress(start + 0.34, timeline.captionsDone, cue);
    for (const [index, amount] of [first, second].entries()) {
      const line = captionText[index];
      const text = line.slice(0, Math.floor(line.length * amount));
      if (captionLines[index].textContent !== text) captionLines[index].textContent = text;
    }
  }

  function publishDip(detail) {
    if (!detail && !dipActive) return;
    dipActive = Boolean(detail);
    introCanvas.dispatchEvent(new CustomEvent("vigilant-dip", { detail }));
  }

  function paintBackdrop(time) {
    const dip = progress(timeline.dip, timeline.dipEnd, time);
    const wash = smooth(progress(0.24, 0.88, dip));
    ctx.fillStyle = "rgba(0,0,0," + (1 - wash) + ")";
    ctx.fillRect(0, 0, width, height);

    if (dip === 0 || dip === 1) {
      publishDip(null);
      return dip;
    }

    const x = width * 0.5;
    const y = height * 0.52;
    const radius = Math.hypot(width / 2, height / 2) * 0.98;
    const crest = mix(0.08, 0.94, dip);
    const strength = smooth(progress(0, 0.18, dip)) * (1 - smooth(progress(0.55, 1, dip)));
    const opening = ctx.createRadialGradient(x, y, 0, x, y, radius * (crest + 0.16));
    opening.addColorStop(0, "rgba(0,0,0,.98)");
    opening.addColorStop(0.68, "rgba(0,0,0,.86)");
    opening.addColorStop(1, "rgba(0,0,0,0)");
    ctx.save();
    ctx.globalCompositeOperation = "destination-out";
    ctx.globalAlpha = smooth(progress(0, 0.21, dip));
    ctx.fillStyle = opening;
    ctx.fillRect(0, 0, width, height);
    ctx.restore();

    const rim = ctx.createRadialGradient(x, y, radius * Math.max(0, crest - 0.09), x, y, radius * (crest + 0.09));
    rim.addColorStop(0, "transparent");
    rim.addColorStop(0.5, "rgba(142,211,255,.24)");
    rim.addColorStop(1, "transparent");
    ctx.globalAlpha = strength;
    ctx.fillStyle = rim;
    ctx.fillRect(0, 0, width, height);
    ctx.globalAlpha = 1;
    publishDip({ x, y, radius, crest, strength });
    return dip;
  }

  function draw(position) {
    const time = position * timeline.finish;
    paintCaptions(time);
    if (position >= 0.985) {
      publishDip(null);
      body.classList.remove("intro-running", "intro-painted");
      return;
    }

    if (!body.classList.contains("intro-running") || !wordBounds) {
      body.classList.add("intro-running");
      resize();
    }
    const hint = 1 - smooth(progress(0, 0.18, position));
    if (hint !== hintOpacity) {
      hintOpacity = hint;
      scrollHint.style.setProperty("--scroll-hint", String(hint));
    }
    const finalScale = wordBounds.width / 559;
    const wordX = x => wordBounds.left + (x - 268) * finalScale;
    const wordY = y => wordBounds.top + (y - 218) * finalScale;

    ctx.setTransform(introCanvas.width / width, 0, 0, introCanvas.height / height, 0, 0);
    ctx.globalAlpha = 1;
    ctx.clearRect(0, 0, width, height);
    const dip = paintBackdrop(time);

    // The bounce affects position only. The V never grows on its way to the wordmark.
    const flight = back(progress(timeline.dockStart, timeline.dock, time), 1.28);
    const logo = {
      x: mix(width * 0.5, wordX(centers[0]), flight),
      y: mix(height * 0.5, wordY(logoCenterY), flight) + Math.sin(dip * Math.PI) ** 2 * Math.min(23, height * 0.035),
      scale: logoScale(time, height, finalScale, logoHeight)
    };

    const charge = smooth(progress(0.84, 1.35, time)) * (1 - smooth(progress(2.14, 2.61, time)));
    if (charge > 0) {
      const glowSize = Math.min(282, 118 * logo.scale);
      ctx.globalAlpha = charge * 0.74;
      ctx.drawImage(halo, logo.x - glowSize, logo.y - glowSize, glowSize * 2, glowSize * 2);
    }

    paintSparks(time, logo);
    const fill = smooth(progress(timeline.fill, timeline.formed, time));
    const glow = smooth(progress(1.89, timeline.formed, time))
      * (1 - smooth(progress(timeline.formed, timeline.cooled, time)));
    paintGlyph(v, centers[0], logoCenterY, logo.x, logo.y, logo.scale, fill, glow);

    for (let index = 1; index < letters.length; index++) {
      const begins = timeline.letters + (index - 1) * 0.085;
      const amount = progress(begins, begins + 0.64, time);
      if (amount === 0) continue;
      const settle = back(amount, 1.61);
      const x = wordX(centers[index]) + mix(14, 0, settle) * finalScale;
      const y = wordY(glyphCenterY) + mix(28, 0, settle) * finalScale;
      const size = finalScale * mix(0.94, 1, settle);
      paintGlyph(letters[index], centers[index], glyphCenterY, x, y, size,
        smooth(progress(0, 0.62, amount)));
    }

    body.classList.add("intro-painted");
  }

  function scrollLength() {
    const root = document.documentElement;
    return Math.max(0, root.scrollHeight - root.clientHeight);
  }

  function positionFromScroll() {
    const distance = scrollLength();
    return reduce.matches || distance === 0 ? 1 : progress(0, distance, window.scrollY);
  }

  function update(now) {
    frame = 0;
    if (autoStart !== null) {
      const position = playbackPosition(autoFrom + Math.max(0, now - autoStart));
      const focusHero = position === 1 && document.activeElement === playButton;
      visibleProgress = scrollProgress = position;
      draw(position);
      if (position < 1) frame = requestAnimationFrame(update);
      else {
        window.scrollTo(0, scrollLength());
        endAutoplay();
        if (focusHero) heading.focus({ preventScroll: true });
      }
      return;
    }
    const delta = lastFrame ? now - lastFrame : 16.7;
    const smoothness = 1 - Math.exp(-delta / 56);
    visibleProgress = mix(visibleProgress, scrollProgress, smoothness);
    if (Math.abs(visibleProgress - scrollProgress) < 0.001) visibleProgress = scrollProgress;
    draw(visibleProgress);

    if (visibleProgress !== scrollProgress) {
      lastFrame = now;
      frame = requestAnimationFrame(update);
    } else {
      lastFrame = 0;
    }
  }

  function readScroll() {
    if (autoStart !== null) return;
    scrollProgress = positionFromScroll();
    if (!frame) frame = requestAnimationFrame(update);
  }

  function jump(position) {
    endAutoplay();
    cancelAnimationFrame(frame);
    frame = lastFrame = 0;
    window.scrollTo(0, scrollLength() * position);
    scrollProgress = visibleProgress = position;
    draw(position);
  }

  function endAutoplay() {
    autoStart = null;
    lastFrame = 0;
    playButton.textContent = "Play intro";
  }

  function takeOver() {
    if (autoStart === null) return;
    endAutoplay();
    window.scrollTo(0, scrollLength() * visibleProgress);
    readScroll();
  }

  function toggleAutoplay() {
    if (autoStart !== null) {
      takeOver();
      return;
    }
    if (reduce.matches || visibleProgress === 1) return;
    autoFrom = playbackClock(visibleProgress * timeline.finish);
    autoStart = performance.now();
    playButton.textContent = "Pause intro";
    if (!frame) frame = requestAnimationFrame(update);
  }

  function syncPreference() {
    replay.hidden = reduce.matches;
    if (reduce.matches) jump(1);
    else setupFromScroll();
  }

  function setupFromScroll() {
    endAutoplay();
    cancelAnimationFrame(frame);
    frame = lastFrame = 0;
    scrollProgress = visibleProgress = positionFromScroll();
    draw(visibleProgress);
  }

  replay.addEventListener("click", () => {
    jump(0);
    playButton.focus({ preventScroll: true });
  });
  playButton.addEventListener("click", toggleAutoplay);
  window.addEventListener("scroll", readScroll, { passive: true });
  window.addEventListener("wheel", takeOver, { passive: true });
  window.addEventListener("touchmove", takeOver, { passive: true });
  window.addEventListener("pageshow", setupFromScroll);
  window.addEventListener("keydown", event => {
    if (["Escape", "ArrowUp", "ArrowDown", "PageUp", "PageDown", "Home", "End"].includes(event.key)
      || (event.key === " " && event.target !== playButton)) takeOver();
    if (event.key.toLowerCase() === "r" && !reduce.matches && !event.repeat &&
      !event.metaKey && !event.ctrlKey && !event.altKey) jump(0);
  });
  window.addEventListener("resize", () => {
    if (body.classList.contains("intro-running")) resize();
    readScroll();
  });
  reduce.addEventListener("change", syncPreference);
  syncPreference();
})();

(() => {
  const stage = document.querySelector(".bg");
  const video = document.querySelector("#vid");
  const surface = document.querySelector("#fabric");
  const intro = document.querySelector("#intro-visual");
  const motionButton = document.querySelector("[data-motion]");
  const replayButton = document.querySelector("[data-replay]");
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");
  const radius = 300;
  const zoom = 1.0144;
  const pointer = { x: 0, y: 0, active: false, strength: 0, shift: false };
  const smooth = (start, end, value) => {
    const time = Math.max(0, Math.min(1, (value - start) / (end - start)));
    return time * time * (3 - 2 * time);
  };
  let width = 1;
  let height = 1;
  let fittedWidth = 1;
  let fittedHeight = 1;
  let xOffset = 0;
  let yOffset = 0;
  let frame = 0;
  let lastTime = 0;
  let renderer;
  let dip = null;
  let dipVideoFrame = 0;
  let lastDipPaint = 0;
  let playbackOverride = null;

  function getCover() {
    const bounds = stage.getBoundingClientRect();
    width = Math.max(1, bounds.width);
    height = Math.max(1, bounds.height);
    if (!video.videoWidth) return;
    const scale = zoom * Math.max(width / video.videoWidth, height / video.videoHeight);
    fittedWidth = video.videoWidth * scale;
    fittedHeight = video.videoHeight * scale;
    xOffset = -0.000432 * width;
    yOffset = 0.003603 * height;
  }

  function attachRenderer() {
    try {
      const result = gpuRenderer(surface);
      if (result) {
        surface.dataset.renderer = "webgl";
        return result;
      }
    } catch (error) {
      // A browser can disable WebGL or its video texture support.
      console.warn("Using the Canvas dot effect.", error.message);
    }
    return attachFallback();
  }

  function attachFallback() {
    // A canvas which has already used WebGL can't also get a 2D context.
    const replacement = surface.cloneNode(false);
    stage.querySelector("#fabric").replaceWith(replacement);
    replacement.dataset.renderer = "canvas2d";
    return softRenderer(replacement);
  }

  function gpuRenderer(canvas) {
    const gl = canvas.getContext("webgl", { alpha: true, premultipliedAlpha: false, antialias: false });
    if (!gl) return null;

    const vertex = [
      "attribute vec2 aPoint;",
      "varying vec2 vScreen;",
      "void main() {",
      "  vScreen = aPoint * vec2(0.5, -0.5) + vec2(0.5);",
      "  gl_Position = vec4(aPoint, 0.0, 1.0);",
      "}"
    ].join("\n");
    const fragment = [
      "precision highp float;",
      "varying vec2 vScreen;",
      "uniform sampler2D uVideo;",
      "uniform vec2 uViewport, uCover, uPointer, uOffset;",
      "uniform float uRadius, uStrength;",
      "uniform vec2 uDip;",
      "void main() {",
      "  vec2 screen = vScreen * uViewport;",
      "  vec2 offset = screen - uPointer;",
      "  float q = length(offset) / uRadius;",
      "  if (q >= 1.0) discard;",
      "  float edge = 1.0 - smoothstep(0.89, 1.0, q);",
      "  float kernel = 1.0 - q * q;",
      "  vec2 samplePoint = screen - offset * uStrength * kernel * kernel;",
      "  vec2 direction = offset / max(length(offset), 1.0);",
      "  float wave = (q - uDip.x) * 8.7;",
      "  float bend = uDip.y * exp(-wave * wave) * sin(wave * 2.8) * 23.0;",
      "  samplePoint -= direction * bend;",
      "  vec2 uv = (samplePoint - uViewport * 0.5 - uOffset) / uCover + 0.5;",
      "  vec3 dotColor = texture2D(uVideo, uv).rgb;",
      "  gl_FragColor = vec4(dotColor, edge);",
      "}"
    ].join("\n");

    function shader(type, source) {
      const result = gl.createShader(type);
      gl.shaderSource(result, source);
      gl.compileShader(result);
      if (!gl.getShaderParameter(result, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(result));
      return result;
    }

    const program = gl.createProgram();
    gl.attachShader(program, shader(gl.VERTEX_SHADER, vertex));
    gl.attachShader(program, shader(gl.FRAGMENT_SHADER, fragment));
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) throw Error(gl.getProgramInfoLog(program));
    gl.useProgram(program);

    const buffer = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1,-1, 3,-1, -1,3]), gl.STATIC_DRAW);
    const point = gl.getAttribLocation(program, "aPoint");
    gl.enableVertexAttribArray(point);
    gl.vertexAttribPointer(point, 2, gl.FLOAT, false, 0, 0);

    const texture = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.uniform1i(gl.getUniformLocation(program, "uVideo"), 0);
    const uniform = {};
    for (const name of ["Viewport", "Cover", "Pointer", "Offset", "Radius", "Strength", "Dip"]) {
      uniform[name] = gl.getUniformLocation(program, "u" + name);
    }
    let lastVideoTime = -1;
    let textureReady = false;
    canvas.addEventListener("webglcontextlost", event => {
      event.preventDefault();
      renderer = attachFallback();
      requestDraw();
    });

    return {
      draw(effect) {
        const ratio = Math.min(devicePixelRatio || 1, 1.8);
        const pixelWidth = Math.round(width * ratio);
        const pixelHeight = Math.round(height * ratio);
        if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
          canvas.width = pixelWidth;
          canvas.height = pixelHeight;
          gl.viewport(0, 0, pixelWidth, pixelHeight);
        }
        const sourceFrame = !video.paused && video.getVideoPlaybackQuality
          ? video.getVideoPlaybackQuality().totalVideoFrames : video.currentTime;
        if (!textureReady || lastVideoTime !== sourceFrame) {
          if (textureReady) {
            gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, gl.RGBA, gl.UNSIGNED_BYTE, video);
          } else {
            gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, video);
            textureReady = true;
          }
          lastVideoTime = sourceFrame;
        }
        gl.uniform2f(uniform.Viewport, width, height);
        gl.uniform2f(uniform.Cover, fittedWidth, fittedHeight);
        gl.uniform2f(uniform.Pointer, effect.x, effect.y);
        gl.uniform2f(uniform.Offset, xOffset, yOffset);
        gl.uniform1f(uniform.Radius, effect.radius);
        gl.uniform1f(uniform.Strength, effect.pull);
        gl.uniform2f(uniform.Dip, effect.crest, effect.ripple);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        canvas.classList.add("is-active");
      },
      hide() { canvas.classList.remove("is-active"); }
    };
  }

  function softRenderer(canvas) {
    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return null;
    const scratch = document.createElement("canvas");
    const scratchCtx = scratch.getContext("2d", { willReadFrequently: true });
    const side = Math.ceil(2 * radius * 0.68) + 2;
    scratch.width = scratch.height = side;
    const target = scratchCtx.createImageData(side, side);
    const rippleProfile = new Float32Array(768);

    return {
      draw(effect) {
        const pixelWidth = Math.round(width);
        const pixelHeight = Math.round(height);
        if (canvas.width !== pixelWidth || canvas.height !== pixelHeight) {
          canvas.width = pixelWidth;
          canvas.height = pixelHeight;
        }
        const sampleScale = (side - 2) / (2 * effect.radius);
        const sideCss = side / sampleScale;
        const left = effect.x - sideCss / 2;
        const top = effect.y - sideCss / 2;
        scratchCtx.clearRect(0, 0, side, side);
        scratchCtx.drawImage(video, ((width - fittedWidth) / 2 + xOffset - left) * sampleScale,
          ((height - fittedHeight) / 2 + yOffset - top) * sampleScale,
          fittedWidth * sampleScale, fittedHeight * sampleScale);
        const current = scratchCtx.getImageData(0, 0, side, side).data;
        const output = target.data;
        const center = side / 2 - 0.5;
        const radiusPx = effect.radius * sampleScale;
        if (effect.ripple > 0) {
          for (let index = 0; index < rippleProfile.length; index++) {
            const q = index / (rippleProfile.length - 1);
            const wave = (q - effect.crest) * 8.7;
            const bend = effect.ripple * Math.exp(-wave * wave) * Math.sin(wave * 2.8) * 23;
            rippleProfile[index] = bend / Math.max(1, q * effect.radius);
          }
        }

        for (let j = 0; j < side; j++) {
          const dy = j - center;
          for (let i = 0; i < side; i++) {
            const offset = (j * side + i) * 4;
            const dx = i - center;
            const distance = (dx * dx + dy * dy) / (radiusPx * radiusPx);
            if (distance >= 1) {
              output[offset + 3] = 0;
              continue;
            }
            const unitDistance = Math.sqrt(distance);
            let curve = 1 - effect.pull * (1 - distance) ** 2;
            if (effect.ripple > 0) {
              curve -= rippleProfile[Math.round(unitDistance * (rippleProfile.length - 1))];
            }
            const x = Math.max(0, Math.min(side - 1.01, center + dx * curve));
            const y = Math.max(0, Math.min(side - 1.01, center + dy * curve));
            const px = Math.floor(x);
            const py = Math.floor(y);
            const fx = x - px;
            const fy = y - py;
            const first = (py * side + px) * 4;
            const next = first + side * 4;

            for (let channel = 0; channel < 3; channel++) {
              const upper = current[first + channel] * (1 - fx) + current[first + 4 + channel] * fx;
              const lower = current[next + channel] * (1 - fx) + current[next + 4 + channel] * fx;
              output[offset + channel] = upper * (1 - fy) + lower * fy;
            }
            output[offset + 3] = 255 * (1 - smooth(0.89, 1, unitDistance));
          }
        }
        scratchCtx.putImageData(target, 0, 0);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(scratch, left, top, sideCss, sideCss);
        canvas.classList.add("is-active");
      },
      hide() { canvas.classList.remove("is-active"); }
    };
  }

  function requestDraw() {
    if (!frame) frame = requestAnimationFrame(draw);
  }

  function followDipVideo() {
    if (!dip?.strength || video.paused || dipVideoFrame) return;
    dipVideoFrame = video.requestVideoFrameCallback(() => {
      dipVideoFrame = 0;
      if (dip?.strength && performance.now() - lastDipPaint > 14) requestDraw();
      else followDipVideo();
    });
  }

  function draw(time) {
    frame = 0;
    const elapsed = lastTime ? time - lastTime : 17;
    lastTime = time;
    const active = pointer.active && !document.body.classList.contains("intro-running");
    const target = active ? (pointer.shift ? -0.53 : 0.59) : 0;
    const step = reduce.matches ? 1 : 1 - Math.exp(-elapsed / 81);
    pointer.strength += (target - pointer.strength) * step;
    if (Math.abs(target - pointer.strength) < 0.002) pointer.strength = target;

    const ripple = dip && dip.strength > 0.001;
    if ((!ripple && pointer.strength === 0) || video.readyState < 2 || document.hidden) {
      if (renderer) renderer.hide();
      lastTime = 0;
      return;
    }

    if (renderer === undefined) renderer = attachRenderer();
    if (!renderer) return;
    try {
      const effect = ripple
        ? { ...dip, pull: 0, ripple: dip.strength }
        : { x: pointer.x, y: pointer.y, radius, pull: pointer.strength, crest: 0, ripple: 0 };
      renderer.draw(effect);
      if (ripple) lastDipPaint = performance.now();
    } catch (error) {
      if (stage.querySelector("#fabric").dataset.renderer === "webgl") {
        renderer = attachFallback();
        requestDraw();
      } else {
        renderer.hide();
        renderer = null;
        console.warn("The background video will keep playing.", error.message);
      }
      return;
    }
    if (ripple && video.requestVideoFrameCallback) followDipVideo();
    else if (!video.paused || pointer.strength !== target) requestDraw();
    else lastTime = 0;
  }

  function point(event) {
    if (document.body.classList.contains("intro-running") ||
      (event.target instanceof Node && (motionButton.contains(event.target) || replayButton.contains(event.target)))) {
      leave();
      return;
    }
    const bounds = stage.getBoundingClientRect();
    pointer.x = event.clientX - bounds.left;
    pointer.y = event.clientY - bounds.top;
    pointer.shift = event.shiftKey;
    pointer.active = true;
    requestDraw();
  }

  function leave() {
    pointer.active = false;
    requestDraw();
  }

  intro.addEventListener("vigilant-dip", event => {
    dip = event.detail;
    if (frame) cancelAnimationFrame(frame);
    if (!dip && dipVideoFrame) {
      video.cancelVideoFrameCallback(dipVideoFrame);
      dipVideoFrame = 0;
    }
    draw(performance.now());
  });
  window.addEventListener("pointermove", event => {
    if (event.pointerType !== "touch" || pointer.active) point(event);
  }, { passive: true });
  window.addEventListener("pointerdown", event => {
    if (event.pointerType === "touch") point(event);
  }, { passive: true });
  window.addEventListener("pointerup", event => {
    if (event.pointerType === "touch") leave();
  }, { passive: true });
  document.documentElement.addEventListener("pointerleave", leave);
  window.addEventListener("pointercancel", leave);
  window.addEventListener("blur", leave);
  window.addEventListener("keydown", event => {
    if (event.key === "Shift") {
      pointer.shift = true;
      requestDraw();
    }
  });
  window.addEventListener("keyup", event => {
    if (event.key === "Shift") {
      pointer.shift = false;
      requestDraw();
    }
  });
  function resize() {
    getCover();
    requestDraw();
  }
  video.addEventListener("loadedmetadata", resize);
  video.addEventListener("loadeddata", requestDraw);
  video.addEventListener("playing", requestDraw);
  new ResizeObserver(resize).observe(stage);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) leave();
  });

  // The companion script contains the supplied MP4 bytes. A local Blob URL
  // keeps the video readable by both renderers when this HTML is opened offline.
  const encoded = globalThis.vigilantVideoBase64;
  if (encoded) {
    const binary = atob(encoded);
    const data = new Uint8Array(binary.length);
    for (let index = 0; index < data.length; index++) data[index] = binary.charCodeAt(index);
    delete globalThis.vigilantVideoBase64;
    video.src = URL.createObjectURL(new Blob([data], { type: "video/mp4" }));
  } else {
    video.src = "bg.mp4";
  }

  function syncPlayback() {
    const shouldPlay = playbackOverride ?? !reduce.matches;
    if (shouldPlay) video.play().catch(updateMotionButton);
    else video.pause();
    updateMotionButton();
    requestDraw();
  }
  function updateMotionButton() {
    motionButton.textContent = video.paused ? "Play background" : "Pause background";
  }
  motionButton.addEventListener("click", () => {
    playbackOverride = video.paused;
    syncPlayback();
  });
  video.addEventListener("pause", updateMotionButton);
  video.addEventListener("play", updateMotionButton);
  reduce.addEventListener("change", syncPlayback);
  syncPlayback();
})();
