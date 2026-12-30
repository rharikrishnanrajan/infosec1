use crate::error::AppError;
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
            return Err(AppError::validation("size", "size must be between 1 and 100"));
        }
        if size > MAX_PAGE_SIZE {
            return Err(AppError::validation("size", "size must be between 1 and 100"));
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
        _ => return Err(AppError::validation("sort", "sort direction must be asc or desc")),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_query_validation() {
        let q = PageQuery::default();
        assert_eq!(q.page_and_size().unwrap(), (0, 20));
        let q = PageQuery { page: Some(-1), size: None, sort: None };
        assert!(q.page_and_size().is_err());
        let q = PageQuery { page: None, size: Some(101), sort: None };
        assert!(q.page_and_size().is_err());
    }

    #[test]
    fn sort_whitelist() {
        let allowed = [("createdAt", "created_at"), ("title", "title")];
        assert_eq!(parse_sort(None, &allowed, "created_at desc").unwrap(), "created_at desc");
        assert_eq!(parse_sort(Some("title,desc"), &allowed, "x").unwrap(), "title desc");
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
}
