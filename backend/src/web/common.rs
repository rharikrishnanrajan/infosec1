use crate::error::AppError;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PAGE_SIZE: i64 = 20;
pub const MAX_PAGE_SIZE: i64 = 100;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PageQuery {
    pub page: Option<i64>,
    pub size: Option<i64>,
    pub sort: Option<String>,
}

impl PageQuery {
    pub fn page(&self) -> Result<i64, AppError> {
        let page = self.page.unwrap_or(0);
        if page < 0 {
            return Err(AppError::validation("page", "page must be 0 or greater"));
        }
        if page > 1_000_000 {
            return Err(AppError::validation("page", "page is too large"));
        }
        Ok(page)
    }

    pub fn size(&self) -> Result<i64, AppError> {
        let size = self.size.unwrap_or(DEFAULT_PAGE_SIZE);
        if size < 1 {
            return Err(AppError::validation(
                "size",
                "size must be between 1 and 100",
            ));
        }
        if size > MAX_PAGE_SIZE {
            return Err(AppError::validation(
                "size",
                "size must be between 1 and 100",
            ));
        }
        Ok(size)
    }

    pub fn page_and_size(&self) -> Result<(i64, i64), AppError> {
        Ok((self.page()?, self.size()?))
    }
}

/// Parses `sort=field,asc|desc` using a whitelist of allowed field names and returns an
/// `ORDER BY` clause that is safe to interpolate. Values are never taken from user input
/// directly.
pub fn parse_sort(
    sort: Option<&str>,
    allowed: &[(&str, &str)],
    default: &'static str,
) -> Result<String, AppError> {
    let Some(raw) = sort.filter(|s| !s.trim().is_empty()) else {
        return Ok(default.to_string());
    };
    let mut parts = raw.split(',');
    let field = parts.next().unwrap_or("").trim();
    let dir = parts
        .next()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "asc".to_string());
    if parts.next().is_some() {
        return Err(AppError::validation("sort", "sort must be field,asc|desc"));
    }
    let column = allowed
        .iter()
        .find(|(name, _)| *name == field)
        .map(|(_, col)| *col)
        .ok_or_else(|| AppError::validation("sort", "Unsupported sort field"))?;
    let direction = match dir.as_str() {
        "asc" => "asc",
        "desc" => "desc",
        _ => {
            return Err(AppError::validation(
                "sort",
                "sort direction must be asc or desc",
            ))
        }
    };
    Ok(format!("{column} {direction}"))
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    pub content: Vec<T>,
    pub page: i64,
    pub size: i64,
    pub total_elements: i64,
    pub total_pages: i64,
}

impl<T> Page<T> {
    pub fn new(content: Vec<T>, page: i64, size: i64, total_elements: i64) -> Self {
        let total_pages = if total_elements <= 0 {
            0
        } else {
            (total_elements + size - 1) / size
        };
        Self {
            content,
            page,
            size,
            total_elements,
            total_pages,
        }
    }
}

pub fn total_pages(total: i64, size: i64) -> i64 {
    if total <= 0 {
        0
    } else {
        (total + size - 1) / size
    }
}

/// Parses an ISO-8601 timestamp or a `YYYY-MM-DD` date used by filters. Date-only values
/// span the whole UTC day (start of day for `from`, end of day for `to`).
pub fn parse_date_bound(
    raw: &str,
    field: &str,
    end_of_day: bool,
) -> Result<DateTime<Utc>, AppError> {
    let value = raw.trim();
    if value.is_empty() {
        return Err(AppError::validation(field, "Invalid date"));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(value) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        let naive = if end_of_day {
            date.and_hms_nano_opt(23, 59, 59, 999_999_999)
        } else {
            date.and_hms_opt(0, 0, 0)
        }
        .ok_or_else(|| AppError::validation(field, "Invalid date"))?;
        return Ok(Utc.from_utc_datetime(&naive));
    }
    Err(AppError::validation(
        field,
        "Use an ISO-8601 date/time or YYYY-MM-DD",
    ))
}

pub type DateRange = (Option<DateTime<Utc>>, Option<DateTime<Utc>>);

pub fn parse_date_range(from: Option<&str>, to: Option<&str>) -> Result<DateRange, AppError> {
    let from = from
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_date_bound(s, "from", false))
        .transpose()?;
    let to = to
        .filter(|s| !s.trim().is_empty())
        .map(|s| parse_date_bound(s, "to", true))
        .transpose()?;
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(AppError::validation(
                "from",
                "The start date must be before the end date",
            ));
        }
    }
    Ok((from, to))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_query_validation() {
        let q = PageQuery::default();
        assert_eq!(q.page_and_size().unwrap(), (0, 20));
        let q = PageQuery {
            page: Some(-1),
            size: None,
            sort: None,
        };
        assert!(q.page_and_size().is_err());
        let q = PageQuery {
            page: None,
            size: Some(101),
            sort: None,
        };
        assert!(q.page_and_size().is_err());
    }

    #[test]
    fn sort_whitelist() {
        let allowed = [("createdAt", "created_at"), ("title", "title")];
        assert_eq!(
            parse_sort(None, &allowed, "created_at desc").unwrap(),
            "created_at desc"
        );
        assert_eq!(
            parse_sort(Some("title,desc"), &allowed, "x").unwrap(),
            "title desc"
        );
        assert!(parse_sort(Some("title;drop table users"), &allowed, "x").is_err());
        assert!(parse_sort(Some("unknown,asc"), &allowed, "x").is_err());
        assert!(parse_sort(Some("title,up"), &allowed, "x").is_err());
    }

    #[test]
    fn page_metadata() {
        let p: Page<i32> = Page::new(vec![1, 2], 0, 20, 42);
        assert_eq!(p.total_pages, 3);
        assert_eq!(Page::<i32>::new(vec![], 0, 20, 0).total_pages, 0);
    }

    #[test]
    fn date_bound_parsing() {
        let from = parse_date_bound("2026-01-02", "from", false).unwrap();
        assert_eq!(from.to_rfc3339(), "2026-01-02T00:00:00+00:00");
        let to = parse_date_bound("2026-01-02", "to", true).unwrap();
        assert_eq!(to.to_rfc3339(), "2026-01-02T23:59:59.999999999+00:00");
        let exact = parse_date_bound("2026-01-02T03:04:05Z", "from", false).unwrap();
        assert_eq!(exact.to_rfc3339(), "2026-01-02T03:04:05+00:00");
        assert!(parse_date_bound("not-a-date", "from", false).is_err());
        assert!(parse_date_range(Some("2026-02-01"), Some("2026-01-01")).is_err());
        assert!(parse_date_range(Some(""), None).unwrap().0.is_none());
    }
}
