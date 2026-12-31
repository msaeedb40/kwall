import { Pipe, PipeTransform } from '@angular/core';

/** Pure duration formatter for microseconds, milliseconds, seconds, minutes, and hours. */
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
    const seconds = ms / 1_000;
    if (seconds < 60) {
      return `${seconds.toFixed(2)} s`;
    }
    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) {
      const remSec = Math.round(seconds % 60);
      return `${minutes}m ${remSec}s`;
    }
    const hours = Math.floor(minutes / 60);
    const remMin = minutes % 60;
    return `${hours}h ${remMin}m`;
  }
}
