import { Pipe, PipeTransform } from '@angular/core';

@Pipe({ name: 'kwallBytes', standalone: true, pure: true })
export class BytesPipe implements PipeTransform {
  transform(value: number): string {
    if (!Number.isFinite(value) || value < 0) {
      return '0 B';
    }
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;
    let idx = 0;
    let n = value;
    while (n >= 1024 && idx < units.length - 1) {
      n /= 1024;
      idx += 1;
    }
    return `${n.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }
}
