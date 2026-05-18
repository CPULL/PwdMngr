using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using PwdMngr;

#nullable disable

namespace PwdMngr.Migrations {
	[DbContext(typeof(PwdDbContext))]
	[Migration("20260513194149_InitialCreate")]
	partial class InitialCreate {
		/// <inheritdoc />
		protected override void BuildTargetModel(ModelBuilder modelBuilder) {
#pragma warning disable 612, 618
			modelBuilder.HasAnnotation("ProductVersion", "8.0.27");

			modelBuilder.Entity("PwdMngr.Pwd", b => {
				b.Property<int>("Id")
					.ValueGeneratedOnAdd()
					.HasColumnType("INTEGER");

				b.Property<int>("Level")
					.HasColumnType("INTEGER");

				b.Property<string>("Notes")
					.HasMaxLength(256)
					.HasColumnType("TEXT");

				b.Property<string>("Password")
					.IsRequired()
					.HasMaxLength(128)
					.HasColumnType("TEXT");

				b.Property<string>("Site")
					.IsRequired()
					.HasMaxLength(256)
					.HasColumnType("TEXT");

				b.Property<string>("User")
					.IsRequired()
					.HasMaxLength(128)
					.HasColumnType("TEXT");

				b.HasKey("Id");
				b.ToTable("Pwds");
			});

			modelBuilder.Entity("PwdMngr.Usr", b => {
				b.Property<int>("Id")
					.ValueGeneratedOnAdd()
					.HasColumnType("INTEGER");

				b.Property<int>("Level")
					.HasColumnType("INTEGER");

				b.Property<string>("Name")
					.IsRequired()
					.HasMaxLength(64)
					.HasColumnType("TEXT");

				b.Property<string>("Password")
					.IsRequired()
					.HasMaxLength(64)
					.HasColumnType("TEXT");

				b.HasKey("Id");
				b.ToTable("Usrs");
			});
#pragma warning restore 612, 618
		}
	}
}
