using Microsoft.EntityFrameworkCore;

namespace PwdMngr {
	public class PwdDbContext : DbContext {
		public PwdDbContext(DbContextOptions<PwdDbContext> options) : base(options) { }

		public DbSet<Usr> Usrs { get; set; } = null!;
		public DbSet<Pwd> Pwds { get; set; } = null!;
	}
}
