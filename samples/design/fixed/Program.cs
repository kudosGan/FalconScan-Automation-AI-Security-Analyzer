// Panda Test design weaknesses - FIXED example (C#). Made up for testing Falcon Scan; every value is fake.
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddRateLimiter(o => o.AddFixedWindowLimiter("login", w => { w.PermitLimit = 5; w.Window = TimeSpan.FromMinutes(1); }));
var app = builder.Build();
if (app.Environment.IsDevelopment()) { app.UseDeveloperExceptionPage(); }
app.UseRateLimiter();
app.MapPost("/api/token", () => new JwtSecurityTokenHandler().WriteToken(new JwtSecurityToken(issuer: "panda", claims: claims, expires: DateTime.UtcNow.AddMinutes(15), signingCredentials: creds))).RequireRateLimiting("login");
app.MapPost("/avatar", async (IFormFile file) => { if (file.Length > 2_000_000 || file.ContentType != "image/png") return Results.BadRequest(); using var s = File.Create("/srv/uploads/" + Guid.NewGuid()); await file.CopyToAsync(s); return Results.Ok(); }).RequireAuthorization();
app.MapPost("/profile/{id}", async (int id, ProfileInput input, ShopDb db, ILogger<Program> log) => { var u = await db.Users.FindAsync(id); u.DisplayName = input.DisplayName; try { await db.SaveChangesAsync(); } catch (Exception ex) { log.LogError(ex, "save failed"); } }).RequireAuthorization();
app.Use(async (ctx, next) => { ctx.Response.Cookies.Append("session", "x", new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax }); await next(); });
app.Run();
