import { redirect } from "next/navigation";

// Root redirect to agents dashboard
export default function HomePage() {
  redirect("/agents");
}
