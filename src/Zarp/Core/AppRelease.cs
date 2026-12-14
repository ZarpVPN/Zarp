using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace Zarp.Core
{
    sealed class AppRelease
    {
        const string Repository = "ZarpVPN/Zarp";
        const int ResponseLimit = 1024 * 1024;
        static readonly Regex StableTag = new Regex(@"\Av?([0-9]+\.[0-9]+\.[0-9]+)\z");
        static readonly Regex InstalledVersion = new Regex(@"\Av?([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\z");

        public string VersionText { get; }
        public string PageUrl { get; }

        AppRelease(string version, string tag)
        {
            VersionText = version;
            PageUrl = "https://github.com/" + Repository + "/releases/tag/" + tag;
        }

        internal static AppRelease NewerThan(string installedVersion, string tag)
        {
            var installed = InstalledVersion.Match(installedVersion ?? "");
            var latest = StableTag.Match(tag ?? "");
            if (!installed.Success || !latest.Success || !Version.TryParse(installed.Groups[1].Value, out var current)
                || !Version.TryParse(latest.Groups[1].Value, out var version)) return null;
            int order = version.CompareTo(current);
            return order > 0 || (order == 0 && installed.Groups[2].Success) ? new AppRelease(latest.Groups[1].Value, tag) : null;
        }

        public static async Task<AppRelease> CheckAsync()
        {
            var assembly = typeof(AppRelease).Assembly;
            string installed = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!InstalledVersion.IsMatch(installed ?? "")) return null;
            try
            {
                using (var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }))
                {
                    client.Timeout = TimeSpan.FromSeconds(8);
                    client.MaxResponseContentBufferSize = ResponseLimit;
                    client.DefaultRequestHeaders.UserAgent.ParseAdd("Zarp-Windows");
                    client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
                    using (var response = await client.GetAsync("https://api.github.com/repos/" + Repository + "/releases/latest").ConfigureAwait(false))
                    {
                        if (!response.IsSuccessStatusCode) return null;
                        var body = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
                        var release = new JavaScriptSerializer { MaxJsonLength = ResponseLimit }.Deserialize<Dictionary<string, object>>(body);
                        if (release == null || !release.TryGetValue("draft", out var draft) || !Equals(draft, false)
                            || !release.TryGetValue("prerelease", out var prerelease) || !Equals(prerelease, false)
                            || !release.TryGetValue("tag_name", out var tag)) return null;
                        return NewerThan(installed, tag as string);
                    }
                }
            }
            catch (Exception e) when (e is HttpRequestException || e is OperationCanceledException || e is ArgumentException || e is InvalidOperationException)
            {
                return null;
            }
        }
    }
}
