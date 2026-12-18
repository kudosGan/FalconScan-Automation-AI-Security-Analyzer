// Panda Test design weaknesses - RISKY example (C#). Made up for testing Falcon Scan; every value is fake.
var app = WebApplication.CreateBuilder(args).Build();
app.UseDeveloperExceptionPage();
app.MapPost("/api/token", () => new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(issuer: "panda", claims: claims, signingCredentials: creds)));
app.MapPost("/avatar", async (IFormFile file) => { using var s = File.Create("wwwroot/" + file.FileName); await file.CopyToAsync(s); });
app.MapPost("/profile/{id}", async (int id, ShopDb db, Controller c) => { var u = await db.Users.FindAsync(id); await c.TryUpdateModelAsync(u); try { await db.SaveChangesAsync(); } catch (Exception) { } });
app.Use(async (ctx, next) => { ctx.Response.Cookies.Append("session", "x", new CookieOptions { HttpOnly = false, Secure = false }); await next(); });
app.Run();
