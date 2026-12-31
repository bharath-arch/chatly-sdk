export interface Box {
  x: number;
  y: number;
  width: number;
  height: number;
}

/** As many as can be recognized */
export const MAX_TILES = 25;
/** Next to a screen */
export const MAX_TILES_BESIDE = 5;
const GAP = 8;

/**
 * Where to draw people in a picture of this size: in a grid, or in a column at the right of
 * something large, which is then the first box.
 */
export function layOut(people: number, hasStage: boolean, width: number, height: number): Box[] {
  if (!hasStage) return grid(Math.min(people, MAX_TILES), { x: 0, y: 0, width, height });
  if (people === 0) return [{ x: 0, y: 0, width, height }];
  const column = Math.round(width / 5);
  const tileHeight = Math.floor(height / MAX_TILES_BESIDE);
  const tiles = Array.from({ length: Math.min(people, MAX_TILES_BESIDE) }, (_, i) =>
    inside({ x: width - column, y: i * tileHeight, width: column, height: tileHeight })
  );
  return [{ x: 0, y: 0, width: width - column, height }, ...tiles];
}

function grid(count: number, { width, height }: Box): Box[] {
  const columns = Math.ceil(Math.sqrt(count));
  const rows = Math.ceil(count / columns);
  const [tileWidth, tileHeight] = [Math.floor(width / columns), Math.floor(height / rows)];
  return Array.from({ length: count }, (_, i) => {
    const row = Math.floor(i / columns);
    // The last row can have fewer, and is in the middle
    const inRow = row === rows - 1 ? count - row * columns : columns;
    const start = Math.floor((width - inRow * tileWidth) / 2);
    return inside({ x: start + (i % columns) * tileWidth, y: row * tileHeight, width: tileWidth, height: tileHeight });
  });
}

const inside = ({ x, y, width, height }: Box): Box => ({ x: x + GAP / 2, y: y + GAP / 2, width: width - GAP, height: height - GAP });

/** The part of a picture that fills a box without distorting it, or all of it with a border. */
export function fit(picture: { width: number; height: number }, box: Box, mode: "cover" | "contain"): { from: Box; to: Box } {
  const scales = [box.width / picture.width, box.height / picture.height];
  const scale = mode === "cover" ? Math.max(...scales) : Math.min(...scales);
  if (mode === "cover") {
    const [width, height] = [box.width / scale, box.height / scale];
    return { from: { x: (picture.width - width) / 2, y: (picture.height - height) / 2, width, height }, to: box };
  }
  const [width, height] = [picture.width * scale, picture.height * scale];
  return {
    from: { x: 0, y: 0, width: picture.width, height: picture.height },
    to: { x: box.x + (box.width - width) / 2, y: box.y + (box.height - height) / 2, width, height },
  };
}
