using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AccessControl.Data;

// Allows migration generation without bootstrapping the web host or creating an admin.
public sealed class AuthDbContextFactory : IDesignTimeDbContextFactory<AuthDbContext>
{
    public AuthDbContext CreateDbContext(string[] args)
    {
        Directory.CreateDirectory("App_Data");
        var connection = Environment.GetEnvironmentVariable("ConnectionStrings__AuthDatabase")
            ?? "Data Source=App_Data/auth.db;Foreign Keys=True";
        return new(new DbContextOptionsBuilder<AuthDbContext>().UseSqlite(connection).Options);
    }
}
