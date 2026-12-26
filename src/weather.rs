#![forbid(unsafe_code)]

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WeatherCity {
    pub name: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WeatherDay {
    pub date: String,
    pub day_label: String,
    pub temp: i32,
    pub temp_min: i32,
    pub icon: String,
    pub weather_code: i32,
    pub is_today: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CompanionWeather {
    pub name: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub temp: i32,
    pub condition: String,
    pub icon: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct WeatherBundle {
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
    pub source: String,
    pub updated_at: String,
    pub current_temp: i32,
    pub wind_kmh: i32,
    pub humidity: i32,
    pub gust_kmh: i32,
    pub hero_line1: String,
    pub hero_line2: String,
    pub blurb: String,
    pub mood: String,
    pub icon: String,
    pub days: Vec<WeatherDay>,
    pub companions: Vec<CompanionWeather>,
}

fn weather_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(4))
        .timeout_read(Duration::from_secs(6))
        .user_agent("KonturGX/1.0")
        .build()
}

fn read_json_resp(resp: ureq::Response) -> Result<serde_json::Value> {
    let mut raw = Vec::new();
    resp.into_reader()
        .take(1_048_576)
        .read_to_end(&mut raw)
        .with_context(|| "Ошибка чтения ответа погоды")?;
    serde_json::from_slice(&raw).with_context(|| "Некорректный JSON от сервиса погоды")
}

fn parse_json_f64(v: &serde_json::Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    v.as_str().and_then(|s| s.trim().parse::<f64>().ok())
}

fn localize_city_ru(agent: &ureq::Agent, city: &mut WeatherCity) {
    let q = city.name.trim();
    if q.is_empty() {
        return;
    }
    let url = format!(
        "https://geocoding-api.open-meteo.com/v1/search?name={}&count=5&language=ru&format=json",
        urlencoding::encode(q)
    );
    let Ok(resp) = agent.get(&url).call() else {
        return;
    };
    let Ok(val) = read_json_resp(resp) else {
        return;
    };
    let Some(results) = val.get("results").and_then(|r| r.as_array()) else {
        return;
    };
    let mut best: Option<&serde_json::Value> = None;
    let mut best_dist = f64::MAX;
    for item in results {
        let Some(lat) = item.get("latitude").and_then(parse_json_f64) else {
            continue;
        };
        let Some(lon) = item.get("longitude").and_then(parse_json_f64) else {
            continue;
        };
        let d = (lat - city.lat).abs() + (lon - city.lon).abs();
        if d < 1.8 && d < best_dist {
            best_dist = d;
            best = Some(item);
        }
    }
    if let Some(hit) = best {
        if let Some(name) = hit.get("name").and_then(|v| v.as_str()).map(str::trim) {
            if !name.is_empty() {
                city.name = name.to_string();
            }
        }
        if let Some(country) = hit.get("country").and_then(|v| v.as_str()).map(str::trim) {
            if !country.is_empty() {
                city.country = country.to_string();
            }
        }
    }
}

pub fn detect_location_by_ip() -> Result<WeatherCity> {
    let agent = weather_agent();

    if let Ok(resp) = agent.get("https://get.geojs.io/v1/ip/geo.json").call() {
        if let Ok(v) = read_json_resp(resp) {
            if let (Some(lat), Some(lon)) = (
                v.get("latitude").and_then(parse_json_f64),
                v.get("longitude").and_then(parse_json_f64),
            ) {
                let city_name = v
                    .get("city")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Ваш город");
                let country = v
                    .get("country")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("");
                let mut c = WeatherCity {
                    name: city_name.to_string(),
                    country: country.to_string(),
                    lat,
                    lon,
                };
                localize_city_ru(&agent, &mut c);
                return Ok(c);
            }
        }
    }

    if let Ok(resp) = agent.get("https://ipwho.is/").call() {
        if let Ok(v) = read_json_resp(resp) {
            let ok = v.get("success").and_then(|x| x.as_bool()).unwrap_or(true);
            if ok {
                if let (Some(lat), Some(lon)) = (
                    v.get("latitude").and_then(parse_json_f64),
                    v.get("longitude").and_then(parse_json_f64),
                ) {
                    let city_name = v
                        .get("city")
                        .and_then(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Ваш город");
                    let country = v
                        .get("country")
                        .and_then(|x| x.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("");
                    let mut c = WeatherCity {
                        name: city_name.to_string(),
                        country: country.to_string(),
                        lat,
                        lon,
                    };
                    localize_city_ru(&agent, &mut c);
                    return Ok(c);
                }
            }
        }
    }

    if let Ok(resp) = agent.get("https://ipapi.co/json/").call() {
        if let Ok(v) = read_json_resp(resp) {
            if let (Some(lat), Some(lon)) = (
                v.get("latitude").and_then(parse_json_f64),
                v.get("longitude").and_then(parse_json_f64),
            ) {
                let city_name = v
                    .get("city")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Ваш город");
                let country = v
                    .get("country_name")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("");
                let mut c = WeatherCity {
                    name: city_name.to_string(),
                    country: country.to_string(),
                    lat,
                    lon,
                };
                localize_city_ru(&agent, &mut c);
                return Ok(c);
            }
        }
    }

    bail!("Не удалось определить местоположение по IP")
}

pub fn search_cities(query: &str) -> Result<Vec<WeatherCity>> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let agent = weather_agent();
    let url = format!(
        "https://geocoding-api.open-meteo.com/v1/search?name={}&count=6&language=ru&format=json",
        urlencoding::encode(trimmed)
    );
    let resp = agent
        .get(&url)
        .call()
        .with_context(|| "Ошибка запроса поиска городов")?;
    let val = read_json_resp(resp)?;

    let mut out = Vec::new();
    let Some(results) = val.get("results").and_then(|r| r.as_array()) else {
        return Ok(out);
    };

    for item in results {
        let Some(name) = item.get("name").and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let Some(lat) = item.get("latitude").and_then(parse_json_f64) else {
            continue;
        };
        let Some(lon) = item.get("longitude").and_then(parse_json_f64) else {
            continue;
        };
        let country = item
            .get("country")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let admin1 = item
            .get("admin1")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let country_label = if !country.is_empty() && !admin1.is_empty() && admin1 != name {
            format!("{country}, {admin1}")
        } else if !country.is_empty() {
            country.to_string()
        } else {
            admin1.to_string()
        };

        let dup = out.iter().any(|c: &WeatherCity| {
            c.name.eq_ignore_ascii_case(name) && (c.lat - lat).abs() < 0.2 && (c.lon - lon).abs() < 0.2
        });
        if !dup {
            out.push(WeatherCity {
                name: name.to_string(),
                country: country_label,
                lat,
                lon,
            });
        }
    }
    Ok(out)
}

fn near_same_city(a: &WeatherCity, b: &WeatherCity) -> bool {
    (a.lat - b.lat).abs() < 0.15 && (a.lon - b.lon).abs() < 0.15
}

pub fn default_companions_for(primary: &WeatherCity, saved: &[WeatherCity]) -> Vec<WeatherCity> {
    let mut picked: Vec<WeatherCity> = Vec::new();
    for c in saved {
        if !near_same_city(c, primary) && !picked.iter().any(|p| near_same_city(p, c)) {
            picked.push(c.clone());
            if picked.len() >= 3 {
                return picked;
            }
        }
    }

    let cl = primary.country.to_ascii_lowercase();
    let is_cis = cl.contains("russia")
        || cl.contains("россия")
        || cl.contains("kazakhstan")
        || cl.contains("казахстан")
        || cl.contains("belarus")
        || cl.contains("беларусь")
        || (primary.lat >= 41.0 && primary.lat <= 75.0 && primary.lon >= 27.0 && primary.lon <= 170.0);

    let fallbacks: Vec<WeatherCity> = if is_cis {
        vec![
            WeatherCity {
                name: "Москва".to_string(),
                country: "Россия".to_string(),
                lat: 55.7558,
                lon: 37.6173,
            },
            WeatherCity {
                name: "Санкт-Петербург".to_string(),
                country: "Россия".to_string(),
                lat: 59.9343,
                lon: 30.3351,
            },
            WeatherCity {
                name: "Екатеринбург".to_string(),
                country: "Россия".to_string(),
                lat: 56.8389,
                lon: 60.6057,
            },
            WeatherCity {
                name: "Сочи".to_string(),
                country: "Россия".to_string(),
                lat: 43.6028,
                lon: 39.7342,
            },
            WeatherCity {
                name: "Казань".to_string(),
                country: "Россия".to_string(),
                lat: 55.7961,
                lon: 49.1064,
            },
        ]
    } else {
        vec![
            WeatherCity {
                name: "London".to_string(),
                country: "United Kingdom".to_string(),
                lat: 51.5074,
                lon: -0.1278,
            },
            WeatherCity {
                name: "Tokyo".to_string(),
                country: "Japan".to_string(),
                lat: 35.6762,
                lon: 139.6503,
            },
            WeatherCity {
                name: "New York".to_string(),
                country: "United States".to_string(),
                lat: 40.7128,
                lon: -74.0060,
            },
            WeatherCity {
                name: "Central Jakarta".to_string(),
                country: "Indonesia".to_string(),
                lat: -6.1865,
                lon: 106.8341,
            },
        ]
    };

    for fb in fallbacks {
        if !near_same_city(&fb, primary) && !picked.iter().any(|p| near_same_city(p, &fb)) {
            picked.push(fb);
            if picked.len() >= 3 {
                break;
            }
        }
    }

    picked
}

pub fn wmo_to_display(code: i32) -> (&'static str, &'static str, &'static str, &'static str, &'static str) {
    match code {
        0 => ("Ясное", "небо", "Ясно", "sun", "clear"),
        1 => ("Преимущественно", "ясно", "В основном ясно", "cloud2", "clear"),
        2 => ("Переменная", "облачность", "Переменная облачность", "cloud2", "cloudy"),
        3 => ("Пасмурная", "погода", "Пасмурно", "cloud", "cloudy"),
        45 | 48 => ("Туман и", "дымка", "Туман", "cloud", "cloudy"),
        51 | 53 | 55 => ("Морось и", "облачность", "Морось", "hail", "rain"),
        56 | 57 => ("Ледяная", "морось", "Ледяная морось", "hail", "snow"),
        61 | 63 => ("Умеренный", "дождь", "Дождь", "hail", "rain"),
        65 | 80..=82 => ("Сильный", "ливень", "Ливень", "hail", "rain"),
        66 | 67 => ("Ледяной", "дождь", "Ледяной дождь", "hail", "snow"),
        71 | 73 | 75 | 77 | 85 | 86 => ("Снег и", "метель", "Снегопад", "hail", "snow"),
        95 | 96 | 99 => ("Гроза и", "сильный дождь", "Гроза", "hail", "storm"),
        _ => ("Переменная", "облачность", "Облачно", "cloud", "cloudy"),
    }
}

pub fn wind_dir_ru(deg: f64) -> &'static str {
    let norm = ((deg % 360.0) + 360.0) % 360.0;
    let idx = ((norm + 22.5) / 45.0).floor() as usize % 8;
    match idx {
        0 => "северный",
        1 => "северо-восточный",
        2 => "восточный",
        3 => "юго-восточный",
        4 => "южный",
        5 => "юго-западный",
        6 => "западный",
        _ => "северо-западный",
    }
}

pub fn weekday_ru_from_iso(date_str: &str) -> &'static str {
    let parts: Vec<&str> = date_str.trim().split('-').collect();
    if parts.len() != 3 {
        return "День";
    }
    let (Ok(mut y), Ok(m), Ok(d)) = (
        parts[0].parse::<i32>(),
        parts[1].parse::<i32>(),
        parts[2].parse::<i32>(),
    ) else {
        return "День";
    };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return "День";
    }
    // Sakamoto's algorithm: 0 = Sunday .. 6 = Saturday
    const T: [i32; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    if m < 3 {
        y -= 1;
    }
    let dow = (y + y / 4 - y / 100 + y / 400 + T[(m - 1) as usize] + d) % 7;
    let dow = (dow + 7) % 7;
    match dow {
        0 => "Воскресенье",
        1 => "Понедельник",
        2 => "Вторник",
        3 => "Среда",
        4 => "Четверг",
        5 => "Пятница",
        _ => "Суббота",
    }
}

pub fn build_forecast_blurb(
    short_cond: &str,
    temp_max: i32,
    temp_min: i32,
    wind_dir_deg: f64,
    wind_kmh: i32,
    precip_prob: i32,
    precip_mm: f64,
) -> String {
    let dir = wind_dir_ru(wind_dir_deg);
    let rain_note = if precip_mm >= 0.1 {
        format!("Ожидается до {precip_mm:.1} мм осадков.")
    } else {
        "Существенных осадков не ожидается.".to_string()
    };
    format!(
        "{short_cond}. Днём до {temp_max}°C, ночью около {temp_min}°C. Ветер {dir}, {wind_kmh} км/ч. Вероятность осадков {precip_prob}%. {rain_note}"
    )
}

pub fn parse_open_meteo_bundle(
    primary: &WeatherCity,
    source: &str,
    updated_at: &str,
    primary_json: &serde_json::Value,
    companions_cities: &[WeatherCity],
    companions_json: Option<&serde_json::Value>,
) -> Result<WeatherBundle> {
    let cur = primary_json
        .get("current")
        .ok_or_else(|| anyhow!("Нет блока current в ответе Open-Meteo"))?;

    let current_temp = cur
        .get("temperature_2m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .round() as i32;
    let humidity = cur
        .get("relative_humidity_2m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .round() as i32;
    let wind_kmh = cur
        .get("wind_speed_10m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .round() as i32;
    let gust_kmh = cur
        .get("wind_gusts_10m")
        .and_then(|v| v.as_f64())
        .unwrap_or(wind_kmh as f64)
        .round() as i32;
    let wind_deg = cur
        .get("wind_direction_10m")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let cur_code = cur
        .get("weather_code")
        .and_then(|v| v.as_i64())
        .unwrap_or(2) as i32;

    let (hero_line1, hero_line2, short_cond, icon, mood) = wmo_to_display(cur_code);

    let daily = primary_json.get("daily");
    let dates = daily
        .and_then(|d| d.get("time"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let max_temps = daily
        .and_then(|d| d.get("temperature_2m_max"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let min_temps = daily
        .and_then(|d| d.get("temperature_2m_min"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let codes = daily
        .and_then(|d| d.get("weather_code"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let probs = daily
        .and_then(|d| d.get("precipitation_probability_max"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    let precips = daily
        .and_then(|d| d.get("precipitation_sum"))
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();

    let count = dates.len().min(6);
    let mut days = Vec::with_capacity(count);
    for (i, date_val) in dates.iter().enumerate().take(count) {
        let date_str = date_val.as_str().unwrap_or("").to_string();
        let day_label = weekday_ru_from_iso(&date_str).to_string();
        let tmax = max_temps
            .get(i)
            .and_then(|v| v.as_f64())
            .unwrap_or(current_temp as f64)
            .round() as i32;
        let tmin = min_temps
            .get(i)
            .and_then(|v| v.as_f64())
            .unwrap_or(current_temp as f64)
            .round() as i32;
        let wcode = codes
            .get(i)
            .and_then(|v| v.as_i64())
            .unwrap_or(cur_code as i64) as i32;
        let (_, _, _, day_icon, _) = wmo_to_display(wcode);
        days.push(WeatherDay {
            date: date_str,
            day_label,
            temp: if i == 0 { current_temp } else { tmax },
            temp_min: tmin,
            icon: day_icon.to_string(),
            weather_code: wcode,
            is_today: i == 0,
        });
    }

    let today_max = max_temps
        .first()
        .and_then(|v| v.as_f64())
        .unwrap_or(current_temp as f64)
        .round() as i32;
    let today_min = min_temps
        .first()
        .and_then(|v| v.as_f64())
        .unwrap_or(current_temp as f64)
        .round() as i32;
    let today_prob = probs
        .first()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .round() as i32;
    let today_precip = precips
        .first()
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);

    let blurb = build_forecast_blurb(
        short_cond,
        today_max,
        today_min,
        wind_deg,
        wind_kmh,
        today_prob,
        today_precip,
    );

    let mut companions = Vec::new();
    let comp_items: Vec<&serde_json::Value> = match companions_json {
        Some(v) if v.is_array() => v.as_array().map(|a| a.iter().collect()).unwrap_or_default(),
        Some(v) if v.is_object() => vec![v],
        _ => Vec::new(),
    };
    for (idx, city) in companions_cities.iter().enumerate() {
        let entry_cur = comp_items.get(idx).and_then(|v| v.get("current"));
        let temp = entry_cur
            .and_then(|c| c.get("temperature_2m"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            .round() as i32;
        let code = entry_cur
            .and_then(|c| c.get("weather_code"))
            .and_then(|v| v.as_i64())
            .unwrap_or(2) as i32;
        let (_, _, cond, cicon, _) = wmo_to_display(code);
        companions.push(CompanionWeather {
            name: city.name.clone(),
            country: city.country.clone(),
            lat: city.lat,
            lon: city.lon,
            temp,
            condition: cond.to_string(),
            icon: cicon.to_string(),
        });
    }

    Ok(WeatherBundle {
        city: primary.name.clone(),
        country: primary.country.clone(),
        lat: primary.lat,
        lon: primary.lon,
        source: source.to_string(),
        updated_at: updated_at.to_string(),
        current_temp,
        wind_kmh,
        humidity,
        gust_kmh,
        hero_line1: hero_line1.to_string(),
        hero_line2: hero_line2.to_string(),
        blurb,
        mood: mood.to_string(),
        icon: icon.to_string(),
        days,
        companions,
    })
}

fn current_utc_hhmm_or_local(primary_json: &serde_json::Value) -> String {
    if let Some(cur_time) = primary_json
        .get("current")
        .and_then(|c| c.get("time"))
        .and_then(|t| t.as_str())
    {
        if let Some((_, hhmm)) = cur_time.split_once('T') {
            if hhmm.len() >= 5 {
                return hhmm[..5].to_string();
            }
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    format!("{h:02}:{m:02}")
}

fn reverse_city_ru(agent: &ureq::Agent, lat: f64, lon: f64) -> (String, String) {
    let url = format!(
        "https://nominatim.openstreetmap.org/reverse?format=json&lat={lat:.4}&lon={lon:.4}&zoom=10&accept-language=ru"
    );
    if let Ok(resp) = agent.get(&url).call() {
        if let Ok(v) = read_json_resp(resp) {
            if let Some(addr) = v.get("address") {
                let city = ["city", "town", "village", "state", "county"]
                    .iter()
                    .find_map(|k| {
                        addr.get(*k)
                            .and_then(|x| x.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("Моё местоположение");
                let country = addr
                    .get("country")
                    .and_then(|x| x.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                return (city.to_string(), country.to_string());
            }
        }
    }
    ("Моё местоположение".to_string(), String::new())
}

pub fn fetch_weather_bundle(
    primary_override: Option<WeatherCity>,
    saved_cities: &[WeatherCity],
    source_hint: &str,
) -> Result<WeatherBundle> {
    let agent = weather_agent();
    let (mut primary, source) = match primary_override {
        Some(city) => (city, source_hint.to_string()),
        None => (detect_location_by_ip()?, "auto".to_string()),
    };
    if primary.name.trim().is_empty() {
        let (r_city, r_country) = reverse_city_ru(&agent, primary.lat, primary.lon);
        primary.name = r_city;
        if primary.country.trim().is_empty() {
            primary.country = r_country;
        }
    }
    let url = format!(
        "https://api.open-meteo.com/v1/forecast?latitude={:.4}&longitude={:.4}&current=temperature_2m,relative_humidity_2m,weather_code,wind_speed_10m,wind_gusts_10m,wind_direction_10m,precipitation&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max,precipitation_sum&wind_speed_unit=kmh&timezone=auto&forecast_days=6",
        primary.lat, primary.lon
    );

    let resp = agent
        .get(&url)
        .call()
        .with_context(|| "Не удалось загрузить прогноз Open-Meteo")?;
    let primary_json = read_json_resp(resp)?;

    let companions_cities = default_companions_for(&primary, saved_cities);
    let companions_json = if companions_cities.is_empty() {
        None
    } else {
        let lats = companions_cities
            .iter()
            .map(|c| format!("{:.4}", c.lat))
            .collect::<Vec<_>>()
            .join(",");
        let lons = companions_cities
            .iter()
            .map(|c| format!("{:.4}", c.lon))
            .collect::<Vec<_>>()
            .join(",");
        let comp_url = format!(
            "https://api.open-meteo.com/v1/forecast?latitude={lats}&longitude={lons}&current=temperature_2m,weather_code&timezone=auto"
        );
        agent
            .get(&comp_url)
            .call()
            .ok()
            .and_then(|r| read_json_resp(r).ok())
    };

    let updated_at = current_utc_hhmm_or_local(&primary_json);
    parse_open_meteo_bundle(
        &primary,
        &source,
        &updated_at,
        &primary_json,
        &companions_cities,
        companions_json.as_ref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_weekday_ru_from_iso() {
        assert_eq!(weekday_ru_from_iso("2026-12-17"), "Четверг");
        assert_eq!(weekday_ru_from_iso("2026-12-20"), "Воскресенье");
        assert_eq!(weekday_ru_from_iso("2024-02-29"), "Четверг");
    }

    #[test]
    fn test_wmo_and_wind_dir() {
        let (l1, l2, cond, icon, mood) = wmo_to_display(95);
        assert_eq!(l1, "Гроза и");
        assert_eq!(l2, "сильный дождь");
        assert_eq!(cond, "Гроза");
        assert_eq!(icon, "hail");
        assert_eq!(mood, "storm");

        assert_eq!(wind_dir_ru(0.0), "северный");
        assert_eq!(wind_dir_ru(90.0), "восточный");
        assert_eq!(wind_dir_ru(225.0), "юго-западный");
    }

    #[test]
    fn test_default_companions_excludes_primary() {
        let moscow = WeatherCity {
            name: "Москва".to_string(),
            country: "Россия".to_string(),
            lat: 55.7558,
            lon: 37.6173,
        };
        let list = default_companions_for(&moscow, &[]);
        assert_eq!(list.len(), 3);
        assert!(!list.iter().any(|c| c.name == "Москва"));
    }

    #[test]
    fn test_parse_open_meteo_bundle_full() -> Result<()> {
        let primary = WeatherCity {
            name: "Екатеринбург".to_string(),
            country: "Россия".to_string(),
            lat: 56.8389,
            lon: 60.6057,
        };
        let primary_json = serde_json::json!({
            "current": {
                "time": "2026-12-17T13:30",
                "temperature_2m": -7.4,
                "relative_humidity_2m": 82.0,
                "weather_code": 73,
                "wind_speed_10m": 18.2,
                "wind_gusts_10m": 31.6,
                "wind_direction_10m": 270.0
            },
            "daily": {
                "time": ["2026-12-17", "2026-12-18", "2026-12-19", "2026-12-20", "2026-12-21", "2026-12-22"],
                "weather_code": [73, 3, 2, 0, 1, 61],
                "temperature_2m_max": [-5.1, -3.2, -1.0, 1.4, -2.0, -4.4],
                "temperature_2m_min": [-11.3, -9.8, -8.1, -6.5, -7.0, -10.2],
                "precipitation_probability_max": [75, 20, 10, 0, 15, 65],
                "precipitation_sum": [2.4, 0.0, 0.0, 0.0, 0.0, 1.8]
            }
        });
        let comps = vec![
            WeatherCity { name: "Москва".into(), country: "Россия".into(), lat: 55.75, lon: 37.61 },
            WeatherCity { name: "Сочи".into(), country: "Россия".into(), lat: 43.60, lon: 39.73 },
        ];
        let comp_json = serde_json::json!([
            { "current": { "temperature_2m": -2.1, "weather_code": 3 } },
            { "current": { "temperature_2m": 11.4, "weather_code": 0 } }
        ]);

        let bundle = parse_open_meteo_bundle(
            &primary,
            "auto",
            "13:30",
            &primary_json,
            &comps,
            Some(&comp_json),
        )?;
        assert_eq!(bundle.city, "Екатеринбург");
        assert_eq!(bundle.current_temp, -7);
        assert_eq!(bundle.wind_kmh, 18);
        assert_eq!(bundle.gust_kmh, 32);
        assert_eq!(bundle.humidity, 82);
        assert_eq!(bundle.hero_line1, "Снег и");
        assert_eq!(bundle.days.len(), 6);
        assert_eq!(bundle.days[0].day_label, "Четверг");
        assert!(bundle.days[0].is_today);
        assert_eq!(bundle.companions.len(), 2);
        assert_eq!(bundle.companions[0].temp, -2);
        assert_eq!(bundle.companions[1].condition, "Ясно");
        assert!(bundle.blurb.contains("западный"));
        Ok(())
    }
}
