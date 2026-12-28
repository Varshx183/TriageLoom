import "./style.css";
export const metadata = {
  title: "TriageLoom · Security operations",
  description: "Investigate security alerts, compare endpoint behavior and review evidence with local AI.",
  icons: { icon: "/loom.svg" },
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
