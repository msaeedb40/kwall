/** Coalesce high-frequency D3 updates to animation frames to prevent UI jank. */
export function createRafCoalescer(render: () => void): () => void {
  let pending = false;
  return () => {
    if (pending) {
      return;
    }
    pending = true;
    window.requestAnimationFrame(() => {
      pending = false;
      render();
    });
  };
}
