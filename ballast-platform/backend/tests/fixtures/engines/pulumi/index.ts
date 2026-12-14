import * as aws from "@pulumi/aws";
import { tags } from "./shared/tags";

export const web = new aws.ec2.SecurityGroup("web", { description: "web", tags });
export const db = new aws.rds.Instance("db", { engine: "postgres", instanceClass: "db.t3.micro", backupRetentionPeriod: 7 });
