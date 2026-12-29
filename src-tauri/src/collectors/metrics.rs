//! Time series, reduced to the few numbers a diagnosis needs.

use chrono::{DateTime, Utc};

use crate::i18n::Message;
use crate::types::MetricSeries;

/// A broad query can match thousands of hosts.
pub const MAX_SERIES: usize = 50;

/// `None` when no point holds a number. Points may come in any order.
pub fn summarize(name: String, unit: Option<String>, mut points: Vec<(DateTime<Utc>, f64)>) -> Option<MetricSeries> {
    points.retain(|(_, value)| value.is_finite());
    points.sort_by_key(|(at, _)| *at);
    let (last_at, last) = *points.last()?;
    let (peak_at, max) = points.iter().copied().max_by(|a, b| a.1.total_cmp(&b.1))?;
    Some(MetricSeries {
        name,
        unit: unit.filter(|u| !u.is_empty()),
        samples: points.len() as u32,
        min: points.iter().map(|(_, v)| *v).fold(f64::INFINITY, f64::min),
        // Dividing first keeps a sum of huge values finite.
        avg: points.iter().map(|(_, v)| v / points.len() as f64).sum(),
        max,
        peak_at,
        last,
        last_at,
    })
}

/// Keeps the first `MAX_SERIES` and says how many were left out.
pub fn limit(metrics: &mut Vec<MetricSeries>, warnings: &mut Vec<Message>) {
    if metrics.len() > MAX_SERIES {
        warnings.push(tr!("{count} metrics matched. The first {kept} were kept. Use a narrower query", count = metrics.len(), kept = MAX_SERIES));
        metrics.truncate(MAX_SERIES);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_come_from_finite_points_in_time_order() {
        let at = |s| DateTime::from_timestamp(s, 0).unwrap();
        let m = summarize("cpu".into(), Some(String::new()), vec![(at(30), 2.0), (at(10), 4.0), (at(20), 9.0), (at(40), f64::NAN)]).unwrap();
        assert_eq!((m.samples, m.min, m.avg, m.max, m.last), (3, 2.0, 5.0, 9.0, 2.0));
        assert_eq!((m.peak_at, m.last_at, m.unit), (at(20), at(30), None));
        assert_eq!(summarize("cpu".into(), None, vec![(at(1), f64::INFINITY)]), None);
    }
}
