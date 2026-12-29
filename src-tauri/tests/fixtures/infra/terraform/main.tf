terraform {
  required_version = ">= 1.6"
}

provider "aws" {
  region = "ap-southeast-1"
}

locals {
  database_url = "postgres://${aws_db_instance.main.username}@${aws_db_instance.main.address}/shop"
}

resource "aws_lb" "web" {
  name            = "shop-web"
  security_groups = [aws_security_group.lb.id]
}

resource "aws_lb_target_group" "web" {
  port     = 3000
  protocol = "HTTP"
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}

resource "aws_ecs_task_definition" "web" {
  family = "web"
  container_definitions = jsonencode([{
    name  = "web"
    image = "registry.example/web:1.0"
    environment = [
      { name = "DATABASE_URL", value = local.database_url },
      { name = "REDIS_HOST", value = aws_elasticache_cluster.sessions.cache_nodes[0].address },
      { name = "SMTP_PASSWORD", value = "correct-horse-battery" },
    ]
  }])
}

resource "aws_ecs_service" "web" {
  name            = "web"
  desired_count   = 2
  launch_type     = "FARGATE"
  task_definition = aws_ecs_task_definition.web.arn

  load_balancer {
    target_group_arn = aws_lb_target_group.web.arn
    container_name   = "web"
    container_port   = 3000
  }
}

resource "aws_sqs_queue" "orders" {
  name = "orders"
}

resource "aws_lambda_function" "invoices" {
  function_name = "invoices"
  runtime       = "nodejs22.x"
  environment {
    variables = {
      BUCKET = aws_s3_bucket.invoices.bucket
    }
  }
}

resource "aws_lambda_event_source_mapping" "orders" {
  event_source_arn = aws_sqs_queue.orders.arn
  function_name    = aws_lambda_function.invoices.arn
}
