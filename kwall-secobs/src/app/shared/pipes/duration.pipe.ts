import { Pipe, PipeTransform } from '@angular/core';

/** Pure duration formatter for microseconds/milliseconds/seconds telemetry. */
@Pipe({ name: 'kwallDuration', standalone: true, pure: true })
export class DurationPipe implements PipeTransform {
  transform(microseconds: number): string {
    if (!Number.isFinite(microseconds) || microseconds < 0) {
      return '0 µs';
    }
    if (microseconds < 1_000) {
      return `${Math.round(microseconds)} µs`;
    }
    const ms = microseconds / 1_000;
    if (ms < 1_000) {
      return `${ms.toFixed(1)} ms`;
    }
    return `${(ms / 1_000).toFixed(2)} s`;
  }
}
