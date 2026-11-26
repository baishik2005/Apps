import { createFileRoute, Navigate } from "@tanstack/react-router";

export const Route = createFileRoute("/job-results/$scanId")({
  component: Redirect,
});

function Redirect() {
  const { scanId } = Route.useParams();
  return <Navigate to="/results/$scanId" params={{ scanId }} replace />;
}
