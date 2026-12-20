using System.Globalization;
using System.Net.Http;
using System.Text.Json;

namespace Downpour_Desktop.Weather;

internal sealed record HourlyWeather(DateTime Time, double Temperature, int RainChance, int Code);

internal sealed record DailyWeather(DateOnly Date, int Code, double Min, double Max, int RainChance);

internal sealed record WeatherSnapshot(
    string Place,
    string Region,
    bool Imperial,
    double Temperature,
    double FeelsLike,
    int Humidity,
    double WindSpeed,
    int WindDirection,
    int Code,
    bool IsDay,
    IReadOnlyList<HourlyWeather> Hours,
    IReadOnlyList<DailyWeather> Days,
    DateTimeOffset Retrieved)
{
    public string TemperatureText => $"{Math.Round(Temperature)}°";

    public string FeelsLikeText => $"{Math.Round(FeelsLike)}°";

    public string WindText => Imperial
        ? $"{Math.Round(WindSpeed)} mph {WeatherText.Compass(WindDirection)}"
        : $"{Math.Round(WindSpeed)} km/h {WeatherText.Compass(WindDirection)}";

    public string LocationText => string.IsNullOrWhiteSpace(Region) || Region == Place
        ? Place
        : $"{Place}, {Region}";
}

/// <summary>
/// Local forecast with no API key: the place comes from the public IP (ipwho.is, then ipapi.co) and the
/// numbers from Open-Meteo. Location is approximate and only the coordinates are sent onward.
/// </summary>
internal static class WeatherService
{
    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(12) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Downpour/1.0 (desktop weather card)");
        return client;
    }

    internal static async Task<WeatherSnapshot> FetchAsync(CancellationToken cancellationToken = default)
    {
        var place = await LocateAsync(cancellationToken).ConfigureAwait(false);
        var imperial = place.CountryCode is "US" or "LR" or "MM";
        var units = imperial ? "&temperature_unit=fahrenheit&wind_speed_unit=mph&precipitation_unit=inch" : string.Empty;
        var url =
            "https://api.open-meteo.com/v1/forecast" +
            $"?latitude={place.Latitude.ToString("0.####", CultureInfo.InvariantCulture)}" +
            $"&longitude={place.Longitude.ToString("0.####", CultureInfo.InvariantCulture)}" +
            "&current=temperature_2m,relative_humidity_2m,apparent_temperature,is_day,weather_code,wind_speed_10m,wind_direction_10m" +
            "&hourly=temperature_2m,precipitation_probability,weather_code" +
            "&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max" +
            "&forecast_days=4&timezone=auto" + units;

        using var response = await GetWithRetryAsync(url, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
        var root = document.RootElement;

        if (!root.TryGetProperty("current", out var current))
            throw new InvalidOperationException("The forecast response had no current conditions.");

        var temperature = Number(current, "temperature_2m");
        var feelsLike = Number(current, "apparent_temperature");
        var humidity = (int)Math.Round(Number(current, "relative_humidity_2m"));
        var windSpeed = Number(current, "wind_speed_10m");
        var windDirection = (int)Math.Round(Number(current, "wind_direction_10m"));
        var code = (int)Math.Round(Number(current, "weather_code"));
        var isDay = Number(current, "is_day") >= 0.5;

        var hours = new List<HourlyWeather>();
        if (root.TryGetProperty("hourly", out var hourly))
        {
            var times = hourly.GetProperty("time");
            var temperatures = hourly.GetProperty("temperature_2m");
            var rain = hourly.GetProperty("precipitation_probability");
            var codes = hourly.GetProperty("weather_code");
            var currentTime = current.TryGetProperty("time", out var stamp) ? stamp.GetString() : null;

            var start = 0;
            if (currentTime is not null)
            {
                for (var i = 0; i < times.GetArrayLength(); i++)
                {
                    if (string.CompareOrdinal(times[i].GetString(), currentTime) < 0) continue;
                    start = i;
                    break;
                }
            }

            for (var i = start; i < times.GetArrayLength() && hours.Count < 12; i++)
            {
                var value = Value(temperatures, i);
                if (double.IsNaN(value)) continue;
                var time = DateTime.TryParse(times[i].GetString(), CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var parsed) ? parsed : DateTime.MinValue;
                hours.Add(new HourlyWeather(time, value, (int)Math.Round(Value(rain, i)), (int)Math.Round(Value(codes, i))));
            }
        }

        var days = new List<DailyWeather>();
        if (root.TryGetProperty("daily", out var daily))
        {
            var times = daily.GetProperty("time");
            var codes = daily.GetProperty("weather_code");
            var maxima = daily.GetProperty("temperature_2m_max");
            var minima = daily.GetProperty("temperature_2m_min");
            var rain = daily.GetProperty("precipitation_probability_max");

            for (var i = 0; i < times.GetArrayLength() && days.Count < 4; i++)
            {
                if (!DateOnly.TryParseExact(times[i].GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture,
                        DateTimeStyles.None, out var date)) continue;
                var high = Value(maxima, i);
                var low = Value(minima, i);
                if (double.IsNaN(high) || double.IsNaN(low)) continue;
                days.Add(new DailyWeather(date, (int)Math.Round(Value(codes, i)), low, high,
                    (int)Math.Round(Value(rain, i))));
            }
        }

        return new WeatherSnapshot(place.City, place.Region, imperial, temperature, feelsLike, humidity,
            windSpeed, windDirection, code, isDay, hours, days, DateTimeOffset.Now);
    }

    /// <summary>One quiet retry: the public endpoints occasionally reset the first TLS connection.</summary>
    private static async Task<HttpResponseMessage> GetWithRetryAsync(string url, CancellationToken cancellationToken)
    {
        try
        {
            return await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            await Task.Delay(350, cancellationToken).ConfigureAwait(false);
            return await Http.GetAsync(url, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<Place> LocateAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await LocateIpWhoIsAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException
                                              or JsonException or InvalidOperationException or FormatException)
        {
            return await LocateIpApiAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<Place> LocateIpWhoIsAsync(CancellationToken cancellationToken)
    {
        var payload = await Http.GetStringAsync("https://ipwho.is/", cancellationToken).ConfigureAwait(false);
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (root.TryGetProperty("success", out var success) && success.ValueKind == JsonValueKind.False)
            throw new InvalidOperationException("The location service refused the request.");
        return ReadPlace(root, "country_code");
    }

    private static async Task<Place> LocateIpApiAsync(CancellationToken cancellationToken)
    {
        var payload = await Http.GetStringAsync("https://ipapi.co/json/", cancellationToken).ConfigureAwait(false);
        using var document = JsonDocument.Parse(payload);
        var root = document.RootElement;
        if (root.TryGetProperty("error", out _)) throw new InvalidOperationException("The fallback location service refused the request.");
        return ReadPlace(root, "country_code");
    }

    private static Place ReadPlace(JsonElement root, string countryField)
    {
        var latitude = Number(root, "latitude");
        var longitude = Number(root, "longitude");
        if (double.IsNaN(latitude) || double.IsNaN(longitude))
            throw new InvalidOperationException("The location service returned no coordinates.");

        var city = Text(root, "city") ?? Text(root, "region") ?? "Current location";
        var region = Text(root, "region") ?? Text(root, "country_name") ?? string.Empty;
        var country = Text(root, countryField) ?? Text(root, "country") ?? string.Empty;
        return new Place(latitude, longitude, city, region, country);
    }

    private static double Number(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number
            ? value.GetDouble()
            : double.NaN;

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static double Value(JsonElement array, int index)
    {
        if (array.ValueKind != JsonValueKind.Array || index >= array.GetArrayLength()) return double.NaN;
        var element = array[index];
        return element.ValueKind == JsonValueKind.Number ? element.GetDouble() : double.NaN;
    }

    private sealed record Place(double Latitude, double Longitude, string City, string Region, string CountryCode);
}

internal static class WeatherText
{
    internal static (string Text, string Glyph) Describe(int code, bool isDay) => code switch
    {
        0 => (isDay ? "Clear sky" : "Clear night", isDay ? "☀" : "🌙"),
        1 => ("Mainly clear", "🌤"),
        2 => ("Partly cloudy", "⛅"),
        3 => ("Overcast", "☁"),
        45 or 48 => ("Fog", "🌫"),
        51 or 53 or 55 => ("Drizzle", "🌦"),
        56 or 57 => ("Freezing drizzle", "🌧"),
        61 => ("Light rain", "🌦"),
        63 => ("Rain", "🌧"),
        65 => ("Heavy rain", "🌧"),
        66 or 67 => ("Freezing rain", "🌧"),
        71 or 73 or 75 => ("Snow", "🌨"),
        77 => ("Snow grains", "🌨"),
        80 or 81 => ("Rain showers", "🌦"),
        82 => ("Violent showers", "⛈"),
        85 or 86 => ("Snow showers", "🌨"),
        95 => ("Thunderstorm", "⛈"),
        96 or 99 => ("Thunderstorm with hail", "⛈"),
        _ => ("Mixed conditions", "🌥")
    };

    internal static string Compass(int degrees) => (((degrees % 360) + 360) % 360) switch
    {
        < 22 => "N",
        < 68 => "NE",
        < 113 => "E",
        < 158 => "SE",
        < 203 => "S",
        < 248 => "SW",
        < 293 => "W",
        < 338 => "NW",
        _ => "N"
    };
}
