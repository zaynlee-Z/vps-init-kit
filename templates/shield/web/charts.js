import { date, number, t } from './i18n.js';

const palette = { hits: '#38BDF8', blocked: '#10B981', grid: '#27364c', text: '#9DAFC8' };
const mono = 'ui-monospace, SFMono-Regular, Consolas, monospace';

function smooth(context, points) {
  context.moveTo(...points[0]);
  for (let index = 1; index < points.length; index += 1) {
    const [lastX, lastY] = points[index - 1];
    const [x, y] = points[index];
    const middle = (lastX + x) / 2;
    context.bezierCurveTo(middle, lastY, middle, y, x, y);
  }
}

function ceiling(value) {
  const unit = 10 ** Math.floor(Math.log10(Math.max(value, 1)));
  return [1, 2, 2.5, 5, 10].map((multiplier) => multiplier * unit).find((tick) => tick >= value) || 1;
}

export function trendChart(canvas, liveLabel, data, window) {
  const context = canvas.getContext('2d');
  if (!context || !data.length) return () => {};
  let selected = -1;
  let geometry;

  function draw() {
    const bounds = canvas.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return;
    const width = bounds.width;
    const height = bounds.height;
    const scale = Math.min(devicePixelRatio || 1, 4);
    if (canvas.width !== Math.round(width * scale) || canvas.height !== Math.round(height * scale)) {
      canvas.width = Math.round(width * scale);
      canvas.height = Math.round(height * scale);
    }
    context.setTransform(scale, 0, 0, scale, 0, 0);
    context.clearRect(0, 0, width, height);
    const compact = width < 460;
    const left = compact ? 31 : 46;
    const right = width - (compact ? 12 : 17);
    const top = compact ? 12 : 16;
    const bottom = height - 28;
    const columns = compact ? 4 : 7;
    const rows = compact ? 2 : 4;
    const max = Math.max(1, ...data.map((point) => point.hits));
    const tick = ceiling(max / rows);
    const plotWidth = right - left;
    const plotHeight = bottom - top;
    const x = (index) => left + index * plotWidth / Math.max(1, data.length - 1);
    const y = (value) => bottom - plotHeight * value / (tick * rows);
    geometry = { left, plotWidth };
    const compactNumber = (value) => number(value, { notation: 'compact', maximumFractionDigits: 1 });
    const timeFormat = window === '24h' ? { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' } : { month: 'numeric', day: 'numeric' };

    context.font = (compact ? '9px ' : '10px ') + mono;
    context.textBaseline = 'middle';
    context.fillStyle = palette.text;
    context.textAlign = 'right';
    for (let index = 0; index <= rows; index += 1) {
      const level = y(index * tick);
      context.strokeStyle = palette.grid;
      context.lineWidth = 1;
      context.setLineDash(index ? [3, 4] : []);
      context.beginPath();
      context.moveTo(left, level);
      context.lineTo(right, level);
      context.stroke();
      context.fillText(compactNumber(index * tick), left - 7, level);
    }
    context.setLineDash([]);
    for (let index = 0; index < Math.min(columns, data.length); index += 1) {
      const point = Math.round(index * (data.length - 1) / (Math.min(columns, data.length) - 1 || 1));
      context.textAlign = index === 0 ? 'left' : index === columns - 1 ? 'right' : 'center';
      context.fillText(date(data[point].bucket, timeFormat), x(point), bottom + 17);
    }

    for (const key of ['hits', 'blocked']) {
      const coords = data.map((point, index) => [x(index), y(point[key])]);
      const fill = context.createLinearGradient(0, top, 0, bottom);
      fill.addColorStop(0, palette[key] + '59');
      fill.addColorStop(1, palette[key] + '05');
      context.beginPath();
      smooth(context, coords);
      context.lineTo(coords.at(-1)[0], bottom);
      context.lineTo(coords[0][0], bottom);
      context.closePath();
      context.fillStyle = fill;
      context.fill();
      context.beginPath();
      smooth(context, coords);
      context.strokeStyle = palette[key];
      context.lineWidth = compact ? 1.7 : 2.2;
      context.stroke();
    }

    if (selected < 0) return;
    const point = data[selected];
    const leftX = x(selected);
    context.strokeStyle = '#859BB8';
    context.lineWidth = 1;
    context.setLineDash([4, 4]);
    context.beginPath();
    context.moveTo(leftX, top);
    context.lineTo(leftX, bottom);
    context.stroke();
    context.setLineDash([]);
    for (const key of ['hits', 'blocked']) {
      context.beginPath();
      context.arc(leftX, y(point[key]), 4, 0, Math.PI * 2);
      context.fillStyle = palette[key];
      context.fill();
      context.strokeStyle = '#0F1624';
      context.lineWidth = 2;
      context.stroke();
    }

    const time = date(point.bucket, { month: 'short', day: 'numeric', ...timeFormat });
    const labels = [`${t('requests')}  ${number(point.hits)}`, `${t('blocked')}  ${number(point.blocked)}`];
    context.textAlign = 'left';
    context.font = '11px system-ui, sans-serif';
    const panelWidth = Math.max(...[time, ...labels].map((label) => context.measureText(label).width)) + 34;
    const panelX = leftX + panelWidth + 20 > width ? Math.max(4, leftX - panelWidth - 12) : leftX + 12;
    const panelY = top + 5;
    context.beginPath();
    if (context.roundRect) context.roundRect(panelX, panelY, panelWidth, 67, 8);
    else context.rect(panelX, panelY, panelWidth, 67);
    context.fillStyle = '#111C2E';
    context.fill();
    context.strokeStyle = '#354A64';
    context.stroke();
    context.fillStyle = '#EEF5FE';
    context.fillText(time, panelX + 11, panelY + 15);
    labels.forEach((label, index) => {
      context.fillStyle = index ? palette.blocked : palette.hits;
      context.fillRect(panelX + 11, panelY + 33 + index * 16, 6, 6);
      context.fillStyle = '#CFDAEB';
      context.fillText(label, panelX + 23, panelY + 36 + index * 16);
    });
    const description = [time, ...labels].join(' · ');
    if (liveLabel.textContent !== description) liveLabel.textContent = description;
  }

  function pointAt(event) {
    if (!geometry) return;
    const position = event.clientX - canvas.getBoundingClientRect().left;
    selected = Math.max(0, Math.min(data.length - 1,
      Math.round((position - geometry.left) / geometry.plotWidth * (data.length - 1))));
    draw();
  }
  function clear() {
    selected = -1;
    liveLabel.textContent = '';
    draw();
  }
  function keyboard(event) {
    if (!['ArrowLeft', 'ArrowRight'].includes(event.key)) return;
    event.preventDefault();
    selected = Math.max(0, Math.min(data.length - 1, selected + (event.key === 'ArrowLeft' ? -1 : 1)));
    draw();
  }
  const resize = new ResizeObserver(draw);
  resize.observe(canvas);
  canvas.addEventListener('pointermove', pointAt);
  canvas.addEventListener('pointerdown', pointAt);
  canvas.addEventListener('pointerleave', clear);
  canvas.addEventListener('blur', clear);
  canvas.addEventListener('keydown', keyboard);
  draw();
  return () => {
    resize.disconnect();
    canvas.removeEventListener('pointermove', pointAt);
    canvas.removeEventListener('pointerdown', pointAt);
    canvas.removeEventListener('pointerleave', clear);
    canvas.removeEventListener('blur', clear);
    canvas.removeEventListener('keydown', keyboard);
  };
}
