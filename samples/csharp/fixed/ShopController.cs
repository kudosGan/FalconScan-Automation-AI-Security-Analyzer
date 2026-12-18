// Panda Test ASP.NET app - FIXED example. Made up for testing Falcon Scan; every value is fake.
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Authorize]
public class ShopController : ControllerBase
{
    private readonly ILogger<ShopController> _logger;
    private const string Files = "/srv/panda/files";

    [HttpGet("/download")]
    public IActionResult Download([FromQuery] string file)
    {
        var path = Path.Combine(Files, Path.GetFileName(file));
        return PhysicalFile(path, "application/octet-stream");
    }

    [HttpGet("/go")]
    public IActionResult Go(string next)
    {
        return Url.IsLocalUrl(next) ? LocalRedirect(next) : Redirect("/");
    }

    [HttpPost("/typed")]
    public object Typed([FromBody] string json)
    {
        return JsonSerializer.Deserialize<ProfileInput>(json);
    }

    [HttpPost("/import")]
    public string Import([FromBody] string xml)
    {
        var doc = new XmlDocument { XmlResolver = null };
        doc.LoadXml(xml);
        return doc.OuterXml;
    }

    [HttpPost("/signup")]
    public string Signup([FromForm] string username, [FromForm] string password)
    {
        _logger.LogInformation("new signup for {Username}", username);
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = new Rfc2898DeriveBytes(password, salt, 310000, HashAlgorithmName.SHA256);
        return Convert.ToBase64String(key.GetBytes(32));
    }

    [HttpPost("/reset")]
    public string Reset()
    {
        var resetToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        return resetToken;
    }

    [HttpPost("/report")]
    public void Report()
    {
        var info = new ProcessStartInfo { FileName = "pg_dump" };
        info.ArgumentList.Add("-h");
        info.ArgumentList.Add("db.panda-test.example.invalid");
        Process.Start(info);
    }
}
